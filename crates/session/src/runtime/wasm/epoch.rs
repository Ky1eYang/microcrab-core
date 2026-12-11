//! Session-owned stores. The catalog and Host never retain Session state.
//! The map lock only selects/drains slots; each worker serializes its own store.

use super::Compiled;
use crate::Error;
use crate::observation::wasm::FailureEvidence;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio_util::sync::CancellationToken;

#[derive(Default)]
pub(crate) struct EpochInstances {
    state: Mutex<EpochState>,
}

#[derive(Default)]
struct EpochState {
    next_generation: u64,
    initialization_complete: bool,
    fresh_initialization_required: bool,
    closed: bool,
    slots: HashMap<usize, Arc<Slot>>,
}

pub(super) struct Slot {
    // Retaining the compiled allocation makes its pointer a stable cache key.
    _compiled: Arc<Compiled>,
    pub(super) generation: u64,
    pub(super) cancellation: CancellationToken,
    epoch_ended: CancellationToken,
    predecessor: Option<u64>,
    failed: AtomicBool,
    worker: Arc<tokio::sync::Mutex<Worker>>,
}

#[derive(Default)]
pub(super) struct Worker {
    initialization_permitted: bool,
    actor: Option<Arc<super::actor::StoreActorHandle>>,
    poisoned: bool,
    failure_evidence: Option<FailureEvidence>,
    replaceable: bool,
    retirement: Option<Retirement>,
}

struct Retirement {
    cleanup: super::RecoveryCleanup,
}

impl Retirement {
    async fn acknowledge(&self, slot: &Slot) -> bool {
        self.cleanup.acknowledge(&slot.epoch_ended).await
    }
}

impl Worker {
    pub(super) fn poisoned(&self) -> Result<(), Error> {
        if !self.poisoned {
            return Ok(());
        }
        use crate::observation::diagnostics::{
            DiagnosticCode, DiagnosticLayer, DiagnosticPhase, EffectKnowledge, ToolDiagnostic,
        };
        let mut diagnostic = ToolDiagnostic::new(
            DiagnosticCode::WasmPoisoned,
            DiagnosticLayer::Runtime,
            DiagnosticPhase::Validation,
        );
        diagnostic.effects = EffectKnowledge::NotStarted;
        if let Some(evidence) = self.failure_evidence {
            diagnostic.evidence_id = Some(evidence.id);
            diagnostic.wasm_failure = evidence.cause;
        }
        Err(Error::diagnostic(diagnostic))
    }

    pub(super) async fn acknowledge_retirement(&mut self, slot: &Slot) -> bool {
        if let Some(retirement) = &self.retirement
            && retirement.acknowledge(slot).await
        {
            self.replaceable = true;
            self.retirement = None;
        }
        self.replaceable
    }

    pub(super) fn ready(&self) -> bool {
        self.initialization_permitted
    }
}

impl EpochInstances {
    pub(crate) fn require_fresh_initialization(&self) {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .fresh_initialization_required = true;
    }
    pub(crate) fn fresh_initialization_required(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .fresh_initialization_required
    }
    pub(crate) fn initialization_complete(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .initialization_complete
    }
    pub(crate) fn permit_initialized_session(&self) {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .initialization_complete = true;
    }
    pub(super) fn is_initialized_for_close(&self, compiled: &Arc<Compiled>) -> bool {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state.closed {
            return false;
        }
        let key = Arc::as_ptr(compiled) as usize;
        state.slots.contains_key(&key)
            || (state.initialization_complete && !state.fresh_initialization_required)
    }
    pub(super) fn slot(&self, compiled: &Arc<Compiled>) -> Result<Arc<Slot>, Error> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state.closed {
            return Err(Error::Cancelled);
        }
        let key = Arc::as_ptr(compiled) as usize;
        if let Some(slot) = state.slots.get(&key) {
            return Ok(slot.clone());
        }
        Self::insert(&mut state, compiled, None)
    }

    fn insert(
        state: &mut EpochState,
        compiled: &Arc<Compiled>,
        predecessor: Option<u64>,
    ) -> Result<Arc<Slot>, Error> {
        state.next_generation = state
            .next_generation
            .checked_add(1)
            .ok_or_else(|| Error::lifecycle("WASM instance generation exhausted"))?;
        let slot = Arc::new(Slot {
            _compiled: compiled.clone(),
            generation: state.next_generation,
            cancellation: CancellationToken::new(),
            epoch_ended: CancellationToken::new(),
            predecessor,
            failed: AtomicBool::new(false),
            worker: Arc::new(tokio::sync::Mutex::new(Worker {
                initialization_permitted: state.initialization_complete || predecessor.is_some(),
                ..Worker::default()
            })),
        });
        state
            .slots
            .insert(Arc::as_ptr(compiled) as usize, slot.clone());
        Ok(slot)
    }

    /// Publish only the exact failed slot's successor, never a replacement for a
    /// later trap or a new Context epoch on behalf of an old invocation.
    pub(super) fn replace(
        &self,
        compiled: &Arc<Compiled>,
        failed: &Arc<Slot>,
    ) -> Result<Option<Arc<Slot>>, Error> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state.closed || failed.epoch_ended.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let Some(current) = state.slots.get(&(Arc::as_ptr(compiled) as usize)) else {
            return Err(Error::Cancelled);
        };
        if Arc::ptr_eq(current, failed) {
            return Self::insert(&mut state, compiled, Some(failed.generation)).map(Some);
        }
        Ok((current.predecessor == Some(failed.generation)).then(|| current.clone()))
    }

    pub(super) fn reset(&self, compiled: &Arc<Compiled>) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(slot) = state.slots.remove(&(Arc::as_ptr(compiled) as usize)) {
            slot.retire();
        }
    }

    /// Invalidate in-flight workers without waiting for their store locks.
    /// Removed slots are never reinserted, even if a stale worker completes.
    pub(crate) fn end(&self) {
        self.clear(false);
    }

    /// Permanently reject acquisition, including after subsequent epoch ends.
    pub(crate) fn close(&self) {
        self.clear(true);
    }

    fn clear(&self, close: bool) {
        let slots = {
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            state.closed |= close;
            let slots = std::mem::take(&mut state.slots);
            // Cancellation belongs inside the map boundary: a new generation
            // cannot be acquired until every old slot has been invalidated.
            for slot in slots.values() {
                slot.retire();
            }
            slots
        };
        drop(slots);
    }
}

impl Drop for EpochInstances {
    fn drop(&mut self) {
        self.close();
    }
}

impl Slot {
    fn retire(&self) {
        self.epoch_ended.cancel();
        self.cancellation.cancel();
        self._compiled.engine.increment_epoch();
    }

    pub(super) async fn lease(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<tokio::sync::OwnedMutexGuard<Worker>, Error> {
        tokio::select! {
            biased;
            _ = cancellation.cancelled() => Err(Error::Cancelled),
            _ = self.cancellation.cancelled() => Err(Error::Cancelled),
            result = self.worker.clone().lock_owned() => Ok(result),
        }
    }

    pub(super) fn already_failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    pub(super) async fn tool_lease(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<tokio::sync::OwnedMutexGuard<Worker>, Error> {
        // Even on a poisoned generation, join the worker to read its settled
        // cleanup and evidence. A lifecycle transition always wins.
        tokio::select! {
            biased;
            _ = cancellation.cancelled() => Err(Error::Cancelled),
            _ = self.epoch_ended.cancelled() => Err(Error::Cancelled),
            result = self.worker.clone().lock_owned() => Ok(result),
        }
    }

    pub(super) async fn run_actor<T, F>(
        &self,
        mut worker: tokio::sync::OwnedMutexGuard<Worker>,
        runtime: &tokio::runtime::Handle,
        call: impl FnOnce(Arc<super::actor::StoreActorHandle>, CancellationToken) -> F,
    ) -> Result<T, Error>
    where
        F: std::future::Future<Output = (Result<T, Error>, super::actor::ActorOutcomeMeta)>,
    {
        if self.cancellation.is_cancelled() {
            return Err(Error::Cancelled);
        }
        worker.poisoned()?;
        let established = worker.ready();
        // Remain poisoned on unwinding; a guest-export Err is a normal result.
        worker.poisoned = true;
        let actor = worker
            .actor
            .get_or_insert_with(|| {
                Arc::new(super::actor::StoreActorHandle::spawn(
                    self._compiled.clone(),
                    self.epoch_ended.clone(),
                    runtime.clone(),
                ))
            })
            .clone();
        let (result, meta) = call(actor.clone(), self.epoch_ended.clone()).await;
        worker.initialization_permitted |= meta.init_ready;
        worker.failure_evidence = meta
            .failure_evidence
            .or_else(|| result.as_ref().err().and_then(FailureEvidence::from_error));
        worker.poisoned =
            meta.poisoned || worker.failure_evidence.is_some() || matches!(&result, Err(Error::Wasm(_)));
        if worker.poisoned {
            self.failed.store(true, Ordering::Release);
            self.cancellation.cancel();
            actor.interrupt();
            let _ = worker.actor.take();
            if let Some(cleanup) = meta.recovery_cleanup {
                // The old Store is retiring. Join only exact owners,
                // with a single aggregate deadline; uncertainty fails closed.
                let retirement = Retirement { cleanup };
                let acknowledged = retirement.acknowledge(self).await;
                worker.replaceable = established && acknowledged;
                if established
                    && !acknowledged
                    && !retirement.cleanup.process_launch_uncertain
                    && !self.epoch_ended.is_cancelled()
                {
                    worker.retirement = Some(retirement);
                }
            }
        }
        if self.epoch_ended.is_cancelled() {
            if let Some(actor) = worker.actor.take() {
                actor.interrupt();
            }
            return Err(Error::Cancelled);
        }
        result
    }
}
