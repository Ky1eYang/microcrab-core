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
use tokio::sync::{oneshot, watch};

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

enum AuditCtrl {
    Flush(oneshot::Sender<Result<(), AuditorError>>),
    Close,
}

struct ProducerSlot {
    channel: ChannelAuditor,
    rx: mpsc::UnboundedReceiver<AuditRecord>,
}

struct WorkerSettlementGuard {
    sticky_error: Arc<Mutex<Option<AuditorError>>>,
    settled_tx: watch::Sender<Option<Result<(), AuditorError>>>,
    completed: bool,
}

impl Drop for WorkerSettlementGuard {
    fn drop(&mut self) {
        if !self.completed {
            latch_error(
                &self.sticky_error,
                AuditorError("audit worker terminated unexpectedly".into()),
            );
            let res = take_sticky_or_ok(&self.sticky_error);
            self.settled_tx.send_replace(Some(res));
        }
    }
}

/// Bridges Core's `Auditor` trait to a bounded async [`EmbedAuditor`] worker task.
pub struct EmbedAuditorBridge {
    inner: Arc<dyn EmbedAuditor>,
    producer: Mutex<ProducerSlot>,
    data_tx: mpsc::Sender<Box<AuditRecord>>,
    ctrl_tx: mpsc::UnboundedSender<AuditCtrl>,
    sticky_error: Arc<Mutex<Option<AuditorError>>>,
    settled_rx: watch::Receiver<Option<Result<(), AuditorError>>>,
    dropped_count: AtomicU64,
    closing: AtomicBool,
    close_sent: AtomicBool,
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
        let (data_tx, mut data_rx) = mpsc::channel::<Box<AuditRecord>>(capacity);
        let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<AuditCtrl>();
        let (settled_tx, settled_rx) = watch::channel(None);
        let sticky_error = Arc::new(Mutex::new(None));

        let worker_inner = Arc::clone(&inner);
        let worker_error = Arc::clone(&sticky_error);
        handle.spawn(async move {
            let mut guard = WorkerSettlementGuard {
                sticky_error: Arc::clone(&worker_error),
                settled_tx: settled_tx.clone(),
                completed: false,
            };

            let mut data_open = true;
            let mut ctrl_open = true;
            while data_open || ctrl_open {
                tokio::select! {
                    biased;
                    maybe_rec = data_rx.recv(), if data_open => {
                        match maybe_rec {
                            Some(record) => {
                                if let Err(err) = worker_inner.on_audit(*record).await {
                                    latch_error(&worker_error, err);
                                }
                            }
                            None => {
                                data_open = false;
                            }
                        }
                    }
                    maybe_ctrl = ctrl_rx.recv(), if ctrl_open => {
                        match maybe_ctrl {
                            Some(AuditCtrl::Flush(reply)) => {
                                while let Ok(record) = data_rx.try_recv() {
                                    if let Err(err) = worker_inner.on_audit(*record).await {
                                        latch_error(&worker_error, err);
                                    }
                                }
                                if let Err(err) = worker_inner.flush().await {
                                    latch_error(&worker_error, err);
                                }
                                let _ = reply.send(take_sticky_or_ok(&worker_error));
                            }
                            Some(AuditCtrl::Close) => {
                                data_rx.close();
                                while let Some(record) = data_rx.recv().await {
                                    if let Err(err) = worker_inner.on_audit(*record).await {
                                        latch_error(&worker_error, err);
                                    }
                                }
                                if let Err(err) = worker_inner.flush().await {
                                    latch_error(&worker_error, err);
                                }
                                settled_tx.send_replace(Some(take_sticky_or_ok(&worker_error)));
                                guard.completed = true;
                                return;
                            }
                            None => {
                                ctrl_open = false;
                            }
                        }
                    }
                }
            }

            if let Err(err) = worker_inner.flush().await {
                latch_error(&worker_error, err);
            }
            settled_tx.send_replace(Some(take_sticky_or_ok(&worker_error)));
            guard.completed = true;
        });

        Arc::new(Self {
            inner,
            producer: Mutex::new(ProducerSlot {
                channel: ChannelAuditor::from_sender(unbounded_tx),
                rx: unbounded_rx,
            }),
            data_tx,
            ctrl_tx,
            sticky_error,
            settled_rx,
            dropped_count: AtomicU64::new(0),
            closing: AtomicBool::new(false),
            close_sent: AtomicBool::new(false),
        })
    }

    /// Number of published audit records dropped because the bounded queue filled or closed.
    pub fn dropped_count(&self) -> u64 {
        self.dropped_count.load(Ordering::Acquire)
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
        match self.data_tx.try_send(Box::new(record)) {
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
        Box::pin(async move {
            let mut settled_rx = self.settled_rx.clone();
            if let Some(res) = settled_rx.borrow().clone() {
                return res;
            }
            let (tx, mut rx) = oneshot::channel();
            if self.ctrl_tx.send(AuditCtrl::Flush(tx)).is_err() {
                if let Some(res) = settled_rx.borrow().clone() {
                    return res;
                }
                return Err(self.current_error().unwrap_or_else(|| {
                    AuditorError("audit worker terminated before flush".into())
                }));
            }
            let settled_fallback = settled_rx.clone();
            tokio::select! {
                biased;
                res = &mut rx => res.unwrap_or_else(|_| {
                    settled_fallback.borrow().clone().unwrap_or_else(|| {
                        Err(self.current_error().unwrap_or_else(|| {
                            AuditorError("audit worker dropped flush reply".into())
                        }))
                    })
                }),
                waited = settled_rx.wait_for(|v| v.is_some()) => match waited {
                    Ok(val) => val.clone().unwrap_or(Ok(())),
                    Err(_) => Err(self.current_error().unwrap_or_else(|| {
                        AuditorError("audit worker terminated before flush".into())
                    })),
                }
            }
        })
    }

    fn settle_terminal(&self) -> microcrab_auditor::BoxFuture<'_, Result<(), AuditorError>> {
        Box::pin(async move {
            self.closing.store(true, Ordering::Release);
            if !self.close_sent.swap(true, Ordering::AcqRel) {
                let _ = self.ctrl_tx.send(AuditCtrl::Close);
            }
            let mut settled_rx = self.settled_rx.clone();
            if let Some(res) = settled_rx.borrow().clone() {
                return res;
            }
            match settled_rx.wait_for(|v| v.is_some()).await {
                Ok(val) => val.clone().unwrap_or(Ok(())),
                Err(_) => take_sticky_or_ok(&self.sticky_error),
            }
        })
    }
}
