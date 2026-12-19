//! Ordered audit admission with a bounded resident lane and private overflow.
mod ingress;

use self::ingress::{Ingress, Next, ScratchReader};
use super::recorder::{
    EffectiveRequest, ProtectedRequest, Recorder, RecorderOptions, Retention, error, json_error,
};
use microcrab_auditor::{
    AuditBody, AuditRecord, Auditor, AuditorError, BoxFuture, HookContext, HookPayload, Injection,
    Moment,
};
use microcrab_storage::AuditAnchor;
use std::{
    collections::HashMap,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::sync::{Notify, Semaphore, oneshot, watch};

struct Shared {
    ingress: Mutex<Ingress>,
    capacity: Arc<Semaphore>,
    ready: Notify,
    failure: Mutex<Option<AuditorError>>,
    closing: AtomicBool,
    settled: watch::Sender<Option<Result<(), AuditorError>>>,
}
impl Shared {
    fn fail(&self, failure: AuditorError) {
        let mut fault = self.failure.lock().unwrap_or_else(|e| e.into_inner());
        if fault.is_none() {
            *fault = Some(failure);
        }
    }
    fn healthy(&self) -> Result<(), AuditorError> {
        self.failure
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .map_or(Ok(()), Err)
    }
    fn is_closing(&self) -> bool {
        self.closing.load(Ordering::Acquire)
    }
    // Ordered with acceptance by the ingress lock. On final handle drop there
    // is no publisher left to fence.
    fn stop_accepting(&self) {
        self.closing.store(true, Ordering::Release);
        self.capacity.close();
        self.ready.notify_one();
    }
    fn producer_failed(&self, failure: AuditorError) {
        self.fail(failure);
        self.stop_accepting();
    }
    fn settle(&self, result: Result<(), AuditorError>) {
        {
            let mut ingress = self.ingress.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(failure) = result {
                self.fail(failure);
            }
            self.stop_accepting();
            *ingress = Ingress::default();
        }
        self.settled.send_replace(Some(self.healthy()));
    }
    async fn closed(&self) -> Result<(), AuditorError> {
        let mut receiver = self.settled.subscribe();
        loop {
            if let Some(result) = receiver.borrow_and_update().clone() {
                return result;
            }
            receiver
                .changed()
                .await
                .map_err(|_| error("audit close owner disappeared"))?;
        }
    }
}
enum Command {
    Effective(
        EffectiveRequest,
        Option<ProtectedRequest>,
        Arc<()>,
        oneshot::Sender<Result<(), AuditorError>>,
    ),
    Published(serde_json::Value),
    Flush(oneshot::Sender<Result<(), AuditorError>>),
}

#[cfg(all(test, feature = "storage-file"))]
mod tests;

#[derive(Clone)]
struct RequestScope {
    epoch: u64,
    subagent: Option<String>,
}
struct RequestHead {
    admission: Arc<()>,
    identity: Option<String>,
}
struct PreparedScope {
    scope: RequestScope,
    generation: u64,
    protected: bool,
}
#[derive(Default)]
struct ScopeHeads {
    history_head: Option<String>,
    main_head: Option<String>,
    generation: u64,
    helpers: HashMap<(u64, String), String>,
    known: HashMap<String, RequestScope>,
    prepared: HashMap<String, PreparedScope>,
    heads: HashMap<String, RequestHead>,
    // In-flight foreground tools retain their admission branch across checkpoint
    // movement. Their producer start clock disambiguates reused conversation IDs.
    tool_history: HashMap<String, Option<String>>,
    tool_history_order: std::collections::VecDeque<String>,
}
impl ScopeHeads {
    // External selection is authoritative. Even ordinary checkpoint movement
    // invalidates ephemeral helper continuity rather than guessing its ancestry.
    fn synchronize(&mut self, anchor: &AuditAnchor) {
        if self.history_head != anchor.history_head || self.main_head != anchor.request_head {
            self.reset_helpers();
            self.history_head = anchor.history_head.clone();
            self.main_head = anchor.request_head.clone();
        }
    }
    fn reset_helpers(&mut self) {
        self.helpers.clear();
        // Clear admissions as well: a late old-branch send cannot advance a head.
        self.prepared.clear();
        self.generation = self.generation.wrapping_add(1);
        // Prune accumulated orphaned entries (e.g., from interrupted/cancelled tools)
        // when crossing a branch boundary and past working window size.
        while self.tool_history.len() > 256 {
            let Some(oldest) = self.tool_history_order.pop_front() else {
                break;
            };
            self.tool_history.remove(&oldest);
        }
    }
    fn parent(&self, epoch: u64, subagent: Option<&str>) -> Option<String> {
        match subagent {
            Some(scope) => self.helpers.get(&(epoch, scope.to_owned())).cloned(),
            None => self
                .main_head
                .as_ref()
                .filter(|head| {
                    self.known
                        .get(*head)
                        .is_some_and(|scope| scope.epoch == epoch && scope.subagent.is_none())
                })
                .cloned(),
        }
    }
}

pub struct NativeAuditor {
    shared: Arc<Shared>,
    anchor: Arc<Mutex<AuditAnchor>>,
    scopes: Arc<Mutex<ScopeHeads>>,
    retention: Retention,
    close_admission: tokio::sync::Mutex<()>,
}
impl NativeAuditor {
    pub async fn open(
        directory: impl AsRef<Path>,
        anchor: Arc<Mutex<AuditAnchor>>,
        options: RecorderOptions,
    ) -> Result<Arc<Self>, AuditorError> {
        Self::open_with_observer(directory, anchor, options, None).await
    }
    pub async fn open_with_observer(
        directory: impl AsRef<Path>,
        anchor: Arc<Mutex<AuditAnchor>>,
        options: RecorderOptions,
        observer: Option<super::CommitObserver>,
    ) -> Result<Arc<Self>, AuditorError> {
        Self::open_source_with_observer(
            microcrab_storage::audit::AuditSource::File(directory.as_ref().to_owned()),
            anchor,
            options,
            observer,
        )
        .await
    }
    pub async fn open_source_with_observer(
        source: microcrab_storage::audit::AuditSource,
        anchor: Arc<Mutex<AuditAnchor>>,
        options: RecorderOptions,
        observer: Option<super::CommitObserver>,
    ) -> Result<Arc<Self>, AuditorError> {
        options.validate()?;
        let pending = options.pending_records;
        let retention = options.retention;
        let recorder = tokio::task::spawn_blocking(move || {
            let mut recorder = Recorder::open_source(source, options)?;
            recorder.observer = observer;
            // Opening already verified the chain and indexed retained effectives,
            // so the branch map is copied instead of re-reading the file.
            let known = recorder
                .effective_scopes()
                .iter()
                .map(|(digest, (epoch, subagent))| {
                    (
                        digest.clone(),
                        RequestScope {
                            epoch: *epoch,
                            subagent: subagent.clone(),
                        },
                    )
                })
                .collect();
            Ok::<_, AuditorError>((recorder, known))
        })
        .await
        .map_err(|_| error("audit open worker failed"))??;
        let (recorder, known) = recorder;
        let mut scopes = ScopeHeads {
            known,
            ..Default::default()
        };
        scopes.synchronize(&anchor.lock().unwrap_or_else(|e| e.into_inner()));
        let (settled, _) = watch::channel(None);
        let scopes = Arc::new(Mutex::new(scopes));
        let shared = Arc::new(Shared {
            ingress: Mutex::new(Ingress::default()),
            capacity: Arc::new(Semaphore::new(pending)),
            ready: Notify::new(),
            failure: Mutex::new(None),
            closing: AtomicBool::new(false),
            settled,
        });
        tokio::spawn(run(recorder, shared.clone(), scopes.clone()));
        Ok(Arc::new(Self {
            shared,
            anchor,
            scopes,
            retention,
            close_admission: tokio::sync::Mutex::new(()),
        }))
    }
    /// Retained identity only, useful for checkpoints without exposing request text.
    pub fn request_head(&self, call: &str) -> Option<String> {
        self.scopes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .heads
            .get(call)
            .and_then(|head| head.identity.clone())
    }
    pub fn failure(&self) -> Option<AuditorError> {
        self.shared.healthy().err()
    }
    /// The actor owns shutdown once admitted; cancellation of a waiter cannot
    /// abandon the lock or lose the settled result needed by another cleanup path.
    pub async fn close(&self) -> Result<(), AuditorError> {
        {
            let _admission = self.close_admission.lock().await;
            if !self.shared.is_closing() {
                let shared = self.shared.clone();
                tokio::task::spawn_blocking(move || {
                    let _order = shared.ingress.lock().unwrap_or_else(|e| e.into_inner());
                    shared.stop_accepting();
                })
                .await
                .map_err(|_| error("audit close admission worker failed"))?;
            }
        }
        self.shared.closed().await
    }
}

impl Drop for NativeAuditor {
    fn drop(&mut self) {
        self.shared.stop_accepting();
    }
}

impl Auditor for NativeAuditor {
    fn is_enabled(&self) -> bool {
        !self.shared.is_closing()
    }
    fn publish(&self, event: Moment, body: AuditBody) {
        let mut ingress = self
            .shared
            .ingress
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if self.shared.is_closing() {
            return;
        }
        let Some(next) = ingress.publication.checked_add(1) else {
            self.shared
                .producer_failed(error("audit producer sequence overflow"));
            return;
        };
        let prepared_event = event == Moment::RequestPrepared;
        let has_sent_body = body.sent_request.is_some();
        let protected_tool_call_ids = body.protected_tool_call_ids;
        let tool_execution_id = body.tool_execution_id;
        let complete = body.outcome.is_some();
        let call = body.call_id.clone();
        let scope = RequestScope {
            epoch: body.epoch,
            subagent: body.subagent.clone(),
        };
        let restored = event == Moment::SessionRestored;
        let record = AuditRecord {
            decision: body.decision,
            sequence: next,
            event,
            epoch: body.epoch,
            subagent: body.subagent,
            turn_id: body.turn_id,
            round: body.round,
            call_id: body.call_id,
            context_fingerprint: body.context_fingerprint,
            context_target: body.context_target,
            tool_call_id: body.tool_call_id,
            payload: body.payload,
            sent_request: body.sent_request.filter(|_| self.retention.sent()),
            request_diff: None,
            response: body.response,
            response_bytes: body.response_bytes,
            response_complete: body.response_complete,
            response_status: body.response_status,
            response_content_type: body.response_content_type,
            started_at_unix_ms: body.started_at_unix_ms,
            elapsed_ms: body.elapsed_ms,
            response_completed_at_ms: body.response_completed_at_ms,
            first_token_ms: body.first_token_ms,
            generation_ms: body.generation_ms,
            timing_source: body.timing_source,
            outcome: body.outcome,
            usage: body.usage,
            protected_tool_call_ids: (event == Moment::RoundCompleted)
                .then_some(protected_tool_call_ids)
                .flatten(),
        };
        let mut value = match serde_json::to_value(record) {
            Ok(value) => value,
            Err(failure) => {
                self.shared.producer_failed(json_error(failure));
                return;
            }
        };
        let mut anchor = self.anchor.lock().unwrap_or_else(|e| e.into_inner());
        let mut scopes = self.scopes.lock().unwrap_or_else(|e| e.into_inner());
        let tool = if matches!(event, Moment::ToolCall | Moment::ToolResult) {
            if let Some(execution_id) = tool_execution_id {
                value["tool_execution_id"] = serde_json::json!(execution_id);
            }
            let key = serde_json::json!([
                value["epoch"],
                value["turn_id"],
                value["round"],
                value["subagent"],
                value["tool_call_id"],
                value["started_at_unix_ms"]
            ])
            .to_string();
            let start = event == Moment::ToolCall && value["tool_call_id"].is_string();
            // Never attach a late or unpaired result to the newly selected branch.
            let history = scopes.tool_history.get(&key).cloned().unwrap_or_else(|| {
                if start {
                    anchor.history_head.clone()
                } else {
                    None
                }
            });
            value["history_head"] = serde_json::json!(&history);
            Some((start, key, history))
        } else {
            None
        };
        if let Ok(permit) = self.shared.capacity.clone().try_acquire_owned() {
            ingress.enqueue(Command::Published(value), permit);
        } else if let Err(failure) = ingress.spill(&value) {
            self.shared.producer_failed(failure);
            return;
        }
        ingress.publication = next;
        if let Some((start, key, history)) = tool {
            if start {
                if !scopes.tool_history.contains_key(&key) {
                    while scopes.tool_history.len() >= 4096 {
                        let Some(oldest) = scopes.tool_history_order.pop_front() else {
                            break;
                        };
                        scopes.tool_history.remove(&oldest);
                    }
                    scopes.tool_history_order.push_back(key.clone());
                    scopes.tool_history.insert(key, history);
                }
            } else if scopes.tool_history.remove(&key).is_some() {
                scopes.tool_history_order.retain(|pending| pending != &key);
            }
        }
        scopes.synchronize(&anchor);
        if restored {
            scopes.reset_helpers();
        }
        if let Some(call) = call {
            if prepared_event
                && let Some(head) = scopes
                    .heads
                    .get(&call)
                    .and_then(|head| head.identity.clone())
                && let Some(prepared) = scopes.prepared.get(&call)
                && (has_sent_body || prepared.protected)
                && prepared.generation == scopes.generation
                && prepared.scope.epoch == scope.epoch
                && prepared.scope.subagent == scope.subagent
            {
                if let Some(helper) = &scope.subagent {
                    scopes
                        .helpers
                        .insert((scope.epoch, helper.clone()), head.clone());
                } else {
                    anchor.request_head = Some(head.clone());
                    // This is our own advancement, not external branch movement.
                    scopes.main_head = anchor.request_head.clone();
                }
            }
            if complete {
                scopes.heads.remove(&call);
                scopes.prepared.remove(&call);
            }
        }
        self.shared.ready.notify_one();
    }
    fn intervene<'a>(
        &'a self,
        moment: Moment,
        context: HookContext<'a>,
    ) -> BoxFuture<'a, Result<Injection, AuditorError>> {
        Box::pin(async move {
            self.shared.healthy()?;
            if moment != Moment::RequestPrepared {
                return Ok(Injection::default());
            }
            let protected = match context.payload {
                HookPayload::ProtectedRequest {
                    tools,
                    tool_result_ids,
                } => Some(ProtectedRequest {
                    frozen_tools: tools,
                    tool_result_ids,
                }),
                _ => None,
            };
            if protected.is_none() && context.request_body.is_none() {
                return Ok(Injection::default());
            }
            let call_id = context
                .call_id
                .ok_or_else(|| error("RequestPrepared recording requires call_id"))?;
            let request_body = if protected.is_none() && self.retention.effective() {
                context.request_body.unwrap_or_default().into()
            } else {
                String::new()
            };
            let mut request = EffectiveRequest {
                call_id,
                epoch: context.epoch,
                turn: context.turn,
                round: context.round,
                parent_request: None,
                history_head: None,
                subagent: context.subagent,
                request_body,
            };
            let Ok(permit) = self.shared.capacity.clone().acquire_owned().await else {
                return self
                    .shared
                    .healthy()
                    .and(Err(error("audit writer is closed")));
            };
            let (reply, result) = oneshot::channel();
            let shared = self.shared.clone();
            let anchor = self.anchor.clone();
            let scopes = self.scopes.clone();
            tokio::task::spawn_blocking(move || {
                let mut ingress = shared.ingress.lock().unwrap_or_else(|e| e.into_inner());
                shared.healthy()?;
                if shared.is_closing() {
                    return Err(error("audit writer is closed"));
                }
                if reply.is_closed() {
                    return Ok(());
                }
                let anchor = anchor.lock().unwrap_or_else(|e| e.into_inner());
                let mut scopes = scopes.lock().unwrap_or_else(|e| e.into_inner());
                scopes.synchronize(&anchor);
                request.history_head = anchor.history_head.clone();
                request.parent_request = scopes.parent(request.epoch, request.subagent.as_deref());
                let admission = Arc::new(());
                let generation = scopes.generation;
                scopes.prepared.insert(
                    request.call_id.clone(),
                    PreparedScope {
                        scope: RequestScope {
                            epoch: request.epoch,
                            subagent: request.subagent.clone(),
                        },
                        generation,
                        protected: protected.is_some(),
                    },
                );
                scopes.heads.insert(
                    request.call_id.clone(),
                    RequestHead {
                        admission: admission.clone(),
                        identity: None,
                    },
                );
                ingress.enqueue(
                    Command::Effective(request, protected, admission, reply),
                    permit,
                );
                shared.ready.notify_one();
                Ok(())
            })
            .await
            .map_err(|_| error("audit effective admission worker failed"))??;
            match result.await {
                Ok(result) => result?,
                Err(_) => self.shared.closed().await?,
            }
            Ok(Injection::default())
        })
    }
    fn flush(&self) -> BoxFuture<'_, Result<(), AuditorError>> {
        Box::pin(async move {
            let Ok(permit) = self.shared.capacity.clone().acquire_owned().await else {
                return self.shared.closed().await;
            };
            let (reply, result) = oneshot::channel();
            let shared = self.shared.clone();
            tokio::task::spawn_blocking(move || {
                let mut ingress = shared.ingress.lock().unwrap_or_else(|e| e.into_inner());
                if !shared.is_closing() && !reply.is_closed() {
                    ingress.enqueue(Command::Flush(reply), permit);
                    shared.ready.notify_one();
                }
            })
            .await
            .map_err(|_| error("audit flush admission worker failed"))?;
            match result.await {
                Ok(result) => result,
                Err(_) => self.shared.closed().await,
            }
        })
    }
}

async fn run(recorder: Recorder, shared: Arc<Shared>, scopes: Arc<Mutex<ScopeHeads>>) {
    let mut recorder = recorder;
    let mut scratch = ScratchReader::default();
    loop {
        shared.ready.notified().await;
        let state = shared.clone();
        let scopes = scopes.clone();
        match tokio::task::spawn_blocking(move || {
            match drain(&mut recorder, &mut scratch, &state, &scopes) {
                Ok(false) => Some((recorder, scratch)),
                result => {
                    drop(recorder);
                    drop(scratch);
                    state.settle(result.map(|_| ()));
                    None
                }
            }
        })
        .await
        {
            Ok(Some((writer, reader))) => {
                recorder = writer;
                scratch = reader;
            }
            Ok(None) => return,
            Err(_) => {
                let _ = tokio::task::spawn_blocking(move || {
                    shared.settle(Err(error("audit writer task failed")));
                })
                .await;
                return;
            }
        }
    }
}

fn drain(
    recorder: &mut Recorder,
    scratch: &mut ScratchReader,
    shared: &Shared,
    scopes: &Mutex<ScopeHeads>,
) -> Result<bool, AuditorError> {
    loop {
        let (next, closing) = {
            let mut ingress = shared.ingress.lock().unwrap_or_else(|e| e.into_inner());
            (ingress.next(scratch)?, shared.is_closing())
        };
        let command = match next {
            Next::Resident(command) => *command,
            Next::Spilled => Command::Published(scratch.read()?),
            Next::Idle if closing => {
                recorder.flush()?;
                return Ok(true);
            }
            Next::Idle => return Ok(false),
        };
        match command {
            Command::Effective(request, protected, admission, reply) => {
                let call = request.call_id.clone();
                let scope = RequestScope {
                    epoch: request.epoch,
                    subagent: request.subagent.clone(),
                };
                let identity = recorder.record_effective(request, protected)?;
                let mut scopes = scopes.lock().unwrap_or_else(|e| e.into_inner());
                scopes.known.insert(identity.clone(), scope);
                if let Some(head) = scopes.heads.get_mut(&call)
                    && Arc::ptr_eq(&head.admission, &admission)
                {
                    head.identity = Some(identity);
                }
                let _ = reply.send(Ok(()));
            }
            Command::Published(record) => recorder.publish(record)?,
            Command::Flush(reply) => {
                recorder.flush()?;
                let _ = reply.send(Ok(()));
            }
        }
    }
}
