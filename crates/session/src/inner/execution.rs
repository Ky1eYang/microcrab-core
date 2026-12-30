//! Own admitted work through caller cancellation, including Host-backed input preparation.
use super::*;
use crate::runtime::lifecycle::{LifecycleEventKind, TurnEndedEvent, TurnSettlement};
use crate::{SessionInput, state::communication::reply::DialogueTerminalReason};
use tracing::Instrument;

struct LiveMeasurementGuard<'a>(&'a SessionInner);
impl Drop for LiveMeasurementGuard<'_> {
    fn drop(&mut self) {
        self.0
            .live_context_measurement
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take();
        self.0.context_measurement_changes.send_replace(());
    }
}

pub(crate) struct ReservationLocks {
    // Deferred Slash hands out the settlement guard before deciding to call a model.
    // Keep the witness until both the worker and receipt owner have finished.
    model_admission: std::sync::OnceLock<crate::PreparedModelAdmission>,
    // Release storage before foreground admission. A public caller is never
    // mistaken for an internal worker, including while waiting for its commit.
    _operation: tokio::sync::OwnedMutexGuard<()>,
    _foreground: tokio::sync::OwnedMutexGuard<()>,
}

pub(crate) struct OperationReservation {
    pub(crate) interrupt_reason: Arc<Mutex<Option<crate::InterruptReason>>>,
    pending: Mutex<Option<PendingResume>>,
    pub(crate) submission_operation_id: Option<String>,
    pub(crate) admission_resolver: Option<Arc<dyn crate::InputAdmissionResolver>>,
    resume_pending: bool,
    pub(crate) user_target: Option<bool>,
    pub(crate) carrier_run: Vec<crate::admission::inbox::IdleCarrier>,
    pub(crate) agent_wake: Option<crate::admission::inbox::AgentWakeEntry>,
    pub(crate) pending_slash: Option<crate::runtime::slash::PendingSlashSettlement>,
    pub(crate) review_commands: String,
    pub(crate) staged_slash_control: Option<StagedSlashControl>,
    pub(crate) locks: Arc<ReservationLocks>,
}
/// Keep the admission reservation through Inbox and active-operation cleanup.
struct InboxTurn {
    turn: TurnGuard,
    operation: Arc<OperationReservation>,
    finished: bool,
}

impl InboxTurn {
    fn finish(&mut self, pause: bool) {
        let inner = &self.turn.inner;
        let cleared_wake = inner
            .inbox
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .end_turn(pause);
        if let Some(anchor) = cleared_wake.and_then(|wake| wake.span_anchor) {
            crate::observation::lifecycle::complete_wake_delivery(
                inner.auditor.as_ref(),
                anchor,
                inner.state.processes().session_id(),
                inner.lifecycle_subagent_id().as_deref(),
                None,
                microcrab_auditor::LifecycleSpanOutcome::Cancelled,
                Some("paused"),
            );
        }
        self.finished = true;
        inner.publish_activity();
        inner.inbox.changed.notify_one();
    }
}

impl Drop for InboxTurn {
    fn drop(&mut self) {
        if !self.finished {
            *self
                .turn
                .inner
                .pending_self_compact
                .lock()
                .unwrap_or_else(|error| error.into_inner()) = None;
            if !self.turn.inner.has_continuation() {
                self.turn
                    .inner
                    .self_compacted_this_turn
                    .store(false, Ordering::Release);
                self.turn
                    .inner
                    .rename_requested_this_turn
                    .store(false, Ordering::Release);
            }
            if self.turn.clear {
                self.turn.inner.faulted.store(true, Ordering::Release);
            }
            self.finish(true);
        }
    }
}

/// A reusable replacement owns admission until all old work has acknowledged
/// settlement. Dropping a cancelled caller releases only the fence, never a worker.
pub(super) struct ReplacementReservation {
    inner: Arc<SessionInner>,
    _operation: OperationReservation,
    _replacement: tokio::sync::OwnedMutexGuard<()>,
}
impl Drop for ReplacementReservation {
    fn drop(&mut self) {
        self.inner.replacing.store(false, Ordering::Release);
        self.inner.inbox.changed.notify_one();
    }
}
struct PendingResume {
    entry: crate::admission::inbox::UserEntry,
    _claim: super::insertion::InputClaimGuard,
}
impl OperationReservation {
    pub(super) fn model_admission(&self) -> Option<&crate::PreparedModelAdmission> {
        self.locks.model_admission.get()
    }

    pub(super) fn from_guards(
        operation: tokio::sync::OwnedMutexGuard<()>,
        foreground: tokio::sync::OwnedMutexGuard<()>,
    ) -> Self {
        Self {
            locks: Arc::new(ReservationLocks {
                model_admission: std::sync::OnceLock::new(),
                _operation: operation,
                _foreground: foreground,
            }),
            interrupt_reason: Arc::new(Mutex::new(None)),
            pending: Mutex::new(None),
            submission_operation_id: None,
            admission_resolver: None,
            resume_pending: false,
            user_target: None,
            carrier_run: Vec::new(),
            agent_wake: None,
            pending_slash: None,
            review_commands: String::new(),
            staged_slash_control: None,
        }
    }
}
impl SessionInner {
    pub(crate) async fn submit_user(
        self: &Arc<Self>,
        input: SessionInput,
        targeted_child: bool,
    ) -> Result<TurnOutcome, Error> {
        self.require_user_input(targeted_child)?;
        // A retiring conversation must reject new input concretely even when
        // an earlier foreground reservation has not yet been released.
        self.ensure_model_open()?;
        let mut reservation = self.reserve_model().await?;
        reservation.user_target = Some(targeted_child);
        self.submit_reserved(
            Some(input),
            None,
            Arc::new(reservation),
            CancellationToken::new(),
        )
        .await
    }
    pub(crate) async fn submit(
        self: &Arc<Self>,
        input: SessionInput,
        events: Option<tokio::sync::mpsc::Sender<crate::ModelEvent>>,
    ) -> Result<TurnOutcome, Error> {
        crate::state::access::validate_change(&input.variables)?;
        self.execute(Some(input), events, None, None, false).await
    }
    pub(crate) async fn resume(
        self: &Arc<Self>,
        events: Option<tokio::sync::mpsc::Sender<crate::ModelEvent>>,
    ) -> Result<TurnOutcome, Error> {
        self.execute(None, events, None, None, false).await
    }
    pub(crate) async fn reserve(&self) -> Result<OperationReservation, Error> {
        self.ensure_open()?;
        if self.replacing.load(Ordering::Acquire) {
            return Err(Error::Busy);
        }
        let foreground = self
            .foreground
            .clone()
            .try_lock_owned()
            .map_err(|_| Error::Busy)?;
        let operation = {
            let queue_guard = crate::observation::lifecycle::LifecycleSpanGuard::start(
                self.auditor.as_ref(),
                microcrab_auditor::LifecycleSpanKind::QueueWait,
                || crate::observation::lifecycle::SpanMeta {
                    session_id: Some(self.state.processes().session_id().to_owned()),
                    subagent_id: self.lifecycle_subagent_id(),
                    hook_name: Some("operation_queue".into()),
                    ..Default::default()
                },
            );
            let operation = self.operation.clone().lock_owned().await;
            queue_guard.complete(microcrab_auditor::LifecycleSpanOutcome::Ok, None);
            operation
        };
        self.ensure_open()?;
        if self.replacing.load(Ordering::Acquire) {
            return Err(Error::Cancelled);
        }
        Ok(OperationReservation::from_guards(operation, foreground))
    }
    /// The single model reservation boundary, also called by autonomous inbox
    /// after its operation-first / foreground-try-lock arbitration.
    pub(super) async fn prepare_model_reservation(
        &self,
        reservation: &mut OperationReservation,
    ) -> Result<(), Error> {
        self.ensure_model_open()?;
        let prepared = self.prepare_model_admission().await?;
        self.ensure_model_open()?;
        if self.replacing.load(Ordering::Acquire) {
            return Err(Error::Cancelled);
        }
        if let Some(prepared) = prepared {
            let mut context = self
                .context
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            self.model_catalog_candidate(&mut context, &prepared, self.has_continuation())?;
            reservation
                .locks
                .model_admission
                .set(prepared)
                .map_err(|_| {
                    Error::lifecycle("model admission already prepared for this operation")
                })?;
        }
        Ok(())
    }

    pub(crate) async fn reserve_model(&self) -> Result<OperationReservation, Error> {
        let mut reservation = self.reserve().await?;
        self.prepare_model_reservation(&mut reservation).await?;
        Ok(reservation)
    }

    pub(super) async fn reserve_replacement(
        self: &Arc<Self>,
    ) -> Result<ReplacementReservation, Error> {
        self.ensure_open()?;
        let replacement = self.replacement.clone().lock_owned().await;
        self.replacing.store(true, Ordering::Release);
        // Arm cancellation before waiting for foreground, including a reservation
        // whose token has not registered yet. Registration rechecks replacing.
        self.interrupt_with_reason(crate::InterruptReason::StateReplaced);
        // Own the reset guard before any await so caller cancellation cannot seal
        // the Session forever. Empty guards are not manufactured.
        struct Reset(Option<Arc<SessionInner>>);
        impl Drop for Reset {
            fn drop(&mut self) {
                if let Some(inner) = &self.0 {
                    inner.replacing.store(false, Ordering::Release);
                    inner.inbox.changed.notify_one();
                }
            }
        }
        let mut reset = Reset(Some(self.clone()));
        self.close_rename().await;
        let foreground = self.foreground.clone().lock_owned().await;
        let operation = self.operation.clone().lock_owned().await;
        self.ensure_open()?;
        reset.0 = None;
        let reservation = ReplacementReservation {
            inner: self.clone(),
            _operation: OperationReservation::from_guards(operation, foreground),
            _replacement: replacement,
        };
        if self.state.live_dialogue_turn().is_none() {
            return Ok(reservation);
        }
        // A dropped replacement caller must not abandon the terminal write or
        // release the foreground fence while the reply adapter still owns it.
        tokio::spawn(async move {
            let mut guard = FaultOnDrop {
                faulted: &reservation.inner.faulted,
                armed: true,
            };
            reservation
                .inner
                .settle_live_external_dialogues(DialogueTerminalReason::Interrupted)
                .await?;
            guard.armed = false;
            drop(guard);
            Ok(reservation)
        })
        .await
        .map_err(|_| {
            Error::lifecycle("external dialogue replacement settlement stopped unexpectedly")
        })?
    }
    pub(crate) async fn reserve_pending_input(
        self: &Arc<Self>,
        inbox_id: &str,
        id: u64,
        revision: u64,
        cancellation: &CancellationToken,
    ) -> Result<OperationReservation, Error> {
        let mut reservation = tokio::select! {
            biased;
            _ = cancellation.cancelled() => return Err(Error::Cancelled),
            result = self.reserve_model() => result?,
        };
        self.ensure_model_open()?;
        if cancellation.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let entry = self
            .inbox
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .claim_pending_resume(inbox_id, id, revision)?;
        let claim = self.input_claim(vec![entry.id]);
        *reservation
            .pending
            .get_mut()
            .unwrap_or_else(|e| e.into_inner()) = Some(PendingResume {
            entry,
            _claim: claim,
        });
        reservation.resume_pending = true;
        self.publish_activity();
        Ok(reservation)
    }
    pub(crate) async fn submit_reserved(
        self: &Arc<Self>,
        input: Option<SessionInput>,
        events: Option<tokio::sync::mpsc::Sender<crate::ModelEvent>>,
        reservation: Arc<OperationReservation>,
        cancellation: CancellationToken,
    ) -> Result<TurnOutcome, Error> {
        let pending = reservation
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(pending) = pending {
            let _claim = pending._claim;
            return self
                .execute(
                    Some(pending.entry.input),
                    events,
                    Some((reservation, cancellation)),
                    Some(pending.entry.id),
                    false,
                )
                .await;
        }
        if let Some(input) = &input {
            crate::state::access::validate_change(&input.variables)?;
        }
        self.execute(
            input,
            events,
            Some((reservation, cancellation)),
            None,
            false,
        )
        .await
    }
    pub(super) async fn execute_queued(
        self: &Arc<Self>,
        entry: crate::admission::inbox::TurnEntry,
        mut reservation: OperationReservation,
    ) -> Result<TurnOutcome, Error> {
        match &entry {
            crate::admission::inbox::TurnEntry::Carriers(run) => {
                reservation.carrier_run = run.clone();
            }
            crate::admission::inbox::TurnEntry::AgentWake(wake) => {
                reservation.agent_wake = Some(wake.clone());
            }
            _ => {}
        }
        let input = match entry.input() {
            Ok(input) => input,
            Err(error) => {
                if let Some(wake) = &reservation.agent_wake {
                    let cleared = self
                        .inbox
                        .state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clear_agent_wake_if(&wake.operation_id);
                    if let Some(anchor) = cleared.and_then(|w| w.span_anchor) {
                        crate::observation::lifecycle::complete_wake_delivery(
                            self.auditor.as_ref(),
                            anchor,
                            self.state.processes().session_id(),
                            self.lifecycle_subagent_id().as_deref(),
                            None,
                            microcrab_auditor::LifecycleSpanOutcome::Cancelled,
                            Some("input_failed"),
                        );
                    }
                }
                return Err(error);
            }
        };
        self.execute(
            Some(input),
            None,
            Some((Arc::new(reservation), CancellationToken::new())),
            Some(entry.id()),
            entry.framework(),
        )
        .await
    }
    async fn execute(
        self: &Arc<Self>,
        mut input: Option<SessionInput>,
        events: Option<tokio::sync::mpsc::Sender<crate::ModelEvent>>,
        reservation: Option<(Arc<OperationReservation>, CancellationToken)>,
        mut queued: Option<u64>,
        mut framework: bool,
    ) -> Result<TurnOutcome, Error> {
        struct WakeClaimGuard {
            inbox: Arc<crate::admission::inbox::Inbox>,
            auditor: Arc<dyn microcrab_auditor::Auditor>,
            session_id: String,
            subagent_id: Option<String>,
            operation_id: Option<String>,
        }
        impl Drop for WakeClaimGuard {
            fn drop(&mut self) {
                if let Some(op_id) = self.operation_id.take() {
                    let cleared = self
                        .inbox
                        .state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clear_agent_wake_if(&op_id);
                    if let Some(anchor) = cleared.and_then(|w| w.span_anchor) {
                        crate::observation::lifecycle::complete_wake_delivery(
                            self.auditor.as_ref(),
                            anchor,
                            &self.session_id,
                            self.subagent_id.as_deref(),
                            None,
                            microcrab_auditor::LifecycleSpanOutcome::Cancelled,
                            Some("wake_aborted"),
                        );
                    }
                }
            }
        }
        let mut wake_claim = WakeClaimGuard {
            inbox: self.inbox.clone(),
            auditor: self.auditor.clone(),
            session_id: self.state.processes().session_id().to_owned(),
            subagent_id: self.lifecycle_subagent_id(),
            operation_id: reservation
                .as_ref()
                .and_then(|(owner, _)| owner.agent_wake.as_ref().map(|w| w.operation_id.clone())),
        };
        self.ensure_model_open()?;
        self.start_inbox_dispatcher();
        let resume_pending = reservation
            .as_ref()
            .is_some_and(|(owner, _)| owner.resume_pending);
        let autonomous = queued.is_some() && !resume_pending;
        let explicit_retry = reservation.is_some() && input.is_none();
        let (operation, token) = match reservation {
            Some(owned) => owned,
            None => (
                Arc::new(self.reserve_model().await?),
                CancellationToken::new(),
            ),
        };
        let mut selected_carriers = operation.carrier_run.clone();
        let mut selected_agent_wake = operation.agent_wake.clone();
        wake_claim.operation_id = selected_agent_wake.as_ref().map(|w| w.operation_id.clone());
        let mut claim = (!framework && selected_agent_wake.is_none())
            .then(|| queued.map(|id| self.input_claim(vec![id])))
            .flatten();
        let cleared_unclaimed_wake = {
            // Publish cancellation while sharing interrupt's active mutex. Close
            // can seal before this lock or cancel the installed token afterward;
            // there is no unobservable token-installation gap.
            let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
            self.ensure_model_open()?;
            if self.replacing.load(Ordering::Acquire) {
                if !token.is_cancelled() {
                    *operation
                        .interrupt_reason
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) =
                        Some(crate::InterruptReason::StateReplaced);
                }
                token.cancel();
                return Err(Error::Cancelled);
            }
            if token.is_cancelled() {
                return Err(Error::Cancelled);
            }
            let mut inbox = self.inbox.state.lock().unwrap_or_else(|e| e.into_inner());
            // [!important] Queue, steer and pending mutations preserve pause.
            // Explicit pending resume clears it only after claiming the exact entry.
            if queued.is_none() || resume_pending {
                inbox.paused = false;
                inbox.model_admission_paused = false;
            }
            if queued.is_none()
                && input.is_none()
                && (!self.has_continuation() || (!explicit_retry && self.retry_ready()))
                && let Some(entry) = inbox.next_turn()
            {
                match &entry {
                    crate::admission::inbox::TurnEntry::Carriers(run) => {
                        selected_carriers = run.clone();
                    }
                    crate::admission::inbox::TurnEntry::AgentWake(wake) => {
                        selected_agent_wake = Some(wake.clone());
                        wake_claim.operation_id = Some(wake.operation_id.clone());
                    }
                    _ => {}
                }
                input = Some(entry.input()?);
                queued = Some(entry.id());
                framework = entry.framework();
                claim = (!framework && selected_agent_wake.is_none())
                    .then(|| self.input_claim(vec![entry.id()]));
            }
            let cleared_unclaimed = if input.is_some() && queued.is_none() && !framework {
                inbox.clear_unclaimed_agent_wake()
            } else {
                None
            };
            inbox.begin_turn();
            inbox.activate_notices();
            *active = Some(super::commands::ActiveOperation {
                token: token.clone(),
                reason: operation.interrupt_reason.clone(),
            });
            cleared_unclaimed
        };
        if let Some(anchor) = cleared_unclaimed_wake.and_then(|w| w.span_anchor) {
            crate::observation::lifecycle::complete_wake_delivery(
                self.auditor.as_ref(),
                anchor,
                self.state.processes().session_id(),
                self.lifecycle_subagent_id().as_deref(),
                None,
                microcrab_auditor::LifecycleSpanOutcome::Cancelled,
                Some("preempted"),
            );
        }
        let inbox_turn = InboxTurn {
            turn: TurnGuard {
                inner: self.clone(),
                clear: false,
            },
            operation,
            finished: false,
        };
        self.publish_activity();
        if let Err(error) = self.ensure_model_open() {
            token.cancel();
            return Err(error);
        }
        self.inbox_validation_failed.store(false, Ordering::SeqCst);
        let (submission_operation_id, admission_resolver, user_source) =
            if let Some(wake) = &selected_agent_wake {
                (
                    Some(wake.operation_id.clone()),
                    None,
                    Some(microcrab_generate_transport::UserSource::Agent {
                        agent_id: wake.source_agent_id.clone(),
                        exchange: None,
                    }),
                )
            } else if let Some(id) = queued.filter(|_| !framework) {
                let inbox = self.inbox.state.lock().unwrap_or_else(|e| e.into_inner());
                inbox.claimed_user(id).map_or((None, None, None), |entry| {
                    (
                        entry.submission_operation_id.clone(),
                        entry.admission_resolver.clone(),
                        entry.source.clone(),
                    )
                })
            } else {
                (
                    inbox_turn.operation.submission_operation_id.clone(),
                    inbox_turn.operation.admission_resolver.clone(),
                    None,
                )
            };
        let inner = self.clone();
        let worker_token = token.clone();
        let turn_end_token = token.clone();
        let pending_slash_initial = inbox_turn.operation.pending_slash.clone();
        let staged_slash_control =
            inbox_turn
                .operation
                .staged_slash_control
                .as_ref()
                .map(|staged| StagedSlashControl {
                    original: staged.original.clone(),
                    candidate: staged.candidate.clone(),
                });
        let turn_span = tracing::info_span!(
            "session_turn",
            session_id = %self.state.processes().session_id(),
            epoch_id = self.state().epoch_id
        );
        let worker = tokio::spawn(async move {
            let mut turn_guard = crate::observation::lifecycle::LifecycleSpanGuard::start(
                inner.auditor.clone(),
                microcrab_auditor::LifecycleSpanKind::Turn,
                || {
                    let cause = if let Some(wake) = &selected_agent_wake {
                        Some(microcrab_auditor::SpanCause {
                            kind: microcrab_auditor::SpanCauseKind::AgentWake,
                            parent_span_id: wake.span_anchor.map(|a| a.span_id),
                            detail: Some(wake.operation_id.clone()),
                        })
                    } else if explicit_retry {
                        Some(microcrab_auditor::SpanCause {
                            kind: microcrab_auditor::SpanCauseKind::Retry,
                            parent_span_id: None,
                            detail: None,
                        })
                    } else {
                        Some(microcrab_auditor::SpanCause {
                            kind: microcrab_auditor::SpanCauseKind::UserInput,
                            parent_span_id: None,
                            detail: None,
                        })
                    };
                    let snap = inner.state();
                    crate::observation::lifecycle::SpanMeta {
                        cause,
                        session_id: Some(inner.state.processes().session_id().to_owned()),
                        subagent_id: inner.lifecycle_subagent_id(),
                        epoch: Some(snap.epoch_id),
                        turn: snap.turn_id,
                        ..Default::default()
                    }
                },
            );
            let wake_claim = wake_claim;
            let mut inbox_turn = inbox_turn;
            let user_target = inbox_turn.operation.user_target.or_else(|| {
                (queued.is_some() && !framework && selected_agent_wake.is_none()).then_some(false)
            });
            let carrier_run = selected_carriers;
            let _claim = claim;
            let mut start_rejected = false;
            let result = AssertUnwindSafe(inner.run_turn(
                input,
                worker_token,
                &mut inbox_turn.turn.clear,
                &mut start_rejected,
                events,
                queued,
                framework,
                submission_operation_id,
                admission_resolver.as_deref(),
                user_source,
                user_target,
                carrier_run.clone(),
                selected_agent_wake.as_ref(),
                inbox_turn.operation.model_admission(),
                staged_slash_control.as_ref(),
                &inbox_turn.operation.review_commands,
                pending_slash_initial,
            ))
            .catch_unwind()
            .await;
            let turn_snap = inner.state();
            turn_guard.set_epoch(Some(turn_snap.epoch_id));
            turn_guard.set_turn(turn_snap.turn_id);
            let admitted = inbox_turn.turn.clear;
            let compact_aborted = inner
                .compact_boundary_aborted
                .swap(false, Ordering::SeqCst);
            let mut outcome = match result {
                Ok(result) => result,
                Err(_) => {
                    if admitted {
                        inner.faulted.store(true, Ordering::Release);
                    }
                    Err(Error::tool("session turn panicked"))
                }
            };
            let completed_normally = outcome.as_ref().is_ok_and(|result| {
                result.stop_reason == crate::runtime::TurnStopReason::ModelCompleted
            }) && !inner.faulted.load(Ordering::Acquire)
                && !inner.has_continuation();
            let completed_turn_facts = completed_normally.then(|| {
                let result = outcome.as_ref().expect("checked ok");
                let snapshot = inner.state();
                inner.turn_completion_facts_for(
                    snapshot.epoch_id,
                    snapshot.turn_id.unwrap_or(snapshot.last_turn_id),
                    result.rounds,
                    &result.content,
                )
            });
            let staged_wake = if admitted
                && completed_turn_facts.is_some()
                && !inner.closed.load(Ordering::Acquire)
                && inner.has_lifecycle_subscriber(LifecycleEventKind::BeforeTurnComplete)
            {
                use crate::runtime::lifecycle::{LifecycleEvent, TurnCompletionEvent};
                let slot = Arc::new(Mutex::new(None));
                let facts = completed_turn_facts.clone().expect("checked some");
                if let Err(error) = inner
                    .dispatch_lifecycle_on_with_wake_and_facts(
                        &inner.state,
                        LifecycleEvent::BeforeTurnComplete(TurnCompletionEvent {
                            epoch_id: facts.epoch_id,
                            turn_id: facts.turn_id,
                        }),
                        &turn_end_token,
                        None,
                        Some(Arc::clone(&slot)),
                        Some(facts),
                    )
                    .await
                {
                    let reason: String = error.diagnostic_reason().chars().take(256).collect();
                    tracing::warn!(event = "before-turn-complete", %reason, "Agent lifecycle notification failed");
                    None
                } else {
                    slot.lock().unwrap_or_else(|e| e.into_inner()).take()
                }
            } else {
                None
            };
            if admitted {
                inner.refresh_turn_ended_projection();
                // Provider failures occur before a response/tool batch is
                // admitted. Preserve the settled Context and allow another input;
                // uncertain tool, protocol and lifecycle failures stay quarantined.
                if !inner.inbox_validation_failed.load(Ordering::SeqCst)
                    && !compact_aborted
                    && !start_rejected
                    && outcome.as_ref().is_err_and(|error| {
                        !(inner.model_retry_ready.load(Ordering::Acquire) && inner.retry_ready())
                            && !matches!(
                                error,
                                Error::Cancelled
                                    | Error::StateObservationConflict
                                    | Error::ProviderStatus { .. }
                                    | Error::TransportFailure(_)
                                    | Error::Transport
                                    | Error::ProviderTimeout
                                    | Error::ProviderIdleTimeout(_)
                                    | Error::Provider(_)
                            )
                            && !matches!(error, Error::Limit(limit) if limit.is_pre_effect())
                    })
                {
                    inner.faulted.store(true, Ordering::SeqCst);
                }
            }
            if admitted
                && !inner.faulted.load(Ordering::SeqCst)
                && !inner.closed.load(Ordering::SeqCst)
            {
                let needs_persist = inner
                    .navigation.continuation
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_some()
                    || outcome.is_err();
                if needs_persist {
                    let context = inner
                        .context
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone();
                    let continuation = if compact_aborted
                        || outcome.as_ref().is_err_and(|error| {
                            (inner.model_retry_ready.load(Ordering::Acquire) && inner.retry_ready())
                                || matches!(
                                    error,
                                    Error::ProviderStatus { .. }
                                        | Error::TransportFailure(_)
                                        | Error::Transport
                                        | Error::ProviderTimeout
                                        | Error::ProviderIdleTimeout(_)
                                        | Error::Provider(_)
                                )
                                || matches!(error, Error::Limit(limit) if limit.is_pre_effect())
                                || (matches!(error, Error::Cancelled)
                                    && inner
                                        .auto_compaction_interrupted
                                        .swap(false, Ordering::SeqCst))
                        })
                    {
                        inner
                            .navigation.continuation
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .clone()
                    } else {
                        None
                    };
                    if let Err(error) = inner.persist(&context, continuation).await {
                        inner.faulted.store(true, Ordering::Release);
                        outcome = Err(error);
                    }
                }
            }
            if admitted
                && !inner.faulted.load(Ordering::SeqCst)
                && !inner.closed.load(Ordering::SeqCst)
                && let Some(settlement) = crate::runtime::lifecycle::TurnSettlement::settled(
                    outcome.as_ref().map(|result| result.stop_reason),
                    inner.has_continuation(),
                )
            {
                if inner.has_lifecycle_subscriber(LifecycleEventKind::OnTurnEnded) {
                    // A cancelled request cannot own the bounded notification of its own settlement.
                    let turn_snapshot = inner.state();
                    inner.notify_lifecycle_event(
                        crate::inner::lifecycle::LifecycleEvent::OnTurnEnded(TurnEndedEvent {
                            epoch_id: turn_snapshot.epoch_id,
                            turn_id: turn_snapshot.turn_id.unwrap_or(turn_snapshot.last_turn_id),
                            outcome: settlement,
                        }),
                        &CancellationToken::new(),
                    ).await;
                }
                let context = inner
                    .context
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .clone();
                if let Err(error) = inner.persist_inter_turn(&context, true).await {
                    inner.faulted.store(true, Ordering::Release);
                    outcome = Err(error);
                }
            }
            if admitted {
                let can_resume = !inner.faulted.load(Ordering::Acquire)
                    && !inner.closed.load(Ordering::Acquire)
                    && !inner.replacing.load(Ordering::Acquire)
                    && !matches!(outcome, Err(Error::Cancelled))
                    && inner.has_continuation();
                if !can_resume {
                    let reason = match outcome {
                        Ok(_) => DialogueTerminalReason::Completed,
                        Err(Error::Cancelled) => DialogueTerminalReason::Cancelled,
                        Err(_) => DialogueTerminalReason::Interrupted,
                    };
                    if let Err(error) = inner.settle_live_external_dialogues(reason).await {
                        inner.faulted.store(true, Ordering::Release);
                        outcome = Err(error);
                    }
                }
            }
            if admitted && !inner.has_continuation() {
                inner.turn_tool_calls_executed.store(0, Ordering::Release);
            }
            if let Ok(result) = &mut outcome {
                if let Some(pending_slash) = inner
                    .active_pending_slash
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take()
                {
                    result.slash = Some(pending_slash.into_settlement(
                        turn_snap.epoch_id,
                        turn_snap.turn_id.unwrap_or(turn_snap.last_turn_id),
                        result,
                    ));
                }
                if let Err(error) = inner.publish_completed_at(
                    turn_snap.epoch_id,
                    turn_snap.turn_id.unwrap_or(turn_snap.last_turn_id),
                    result,
                    autonomous,
                ) {
                    outcome = Err(error);
                }
            }
            if autonomous
                && let Err(error) = &outcome
                && (admitted || selected_agent_wake.is_none())
            {
                let reason = *inbox_turn
                    .operation
                    .interrupt_reason
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                inner.publish_inbox_failure(error, reason);
            }
            drop(wake_claim);
            if !inner.has_continuation() {
                *inner
                    .active_pending_slash
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = None;
            }
            if let Some(facts) = completed_turn_facts.as_ref().filter(|_| {
                admitted
                    && outcome.as_ref().is_ok_and(|result| {
                        result.stop_reason == crate::runtime::TurnStopReason::ModelCompleted
                    })
                    && !inner.has_continuation()
            }) {
                inner.stage_post_settlement_agent_wake(
                    staged_wake,
                    facts,
                    turn_end_token.is_cancelled(),
                );
            }
            // Publish quiescence while still holding the admission reservation.
            inbox_turn.finish(
                (outcome.is_err() && (admitted || selected_agent_wake.is_none()))
                    || inner.has_continuation(),
            );
            turn_guard.finish_result(&outcome);
            outcome
        }.instrument(turn_span));
        let _cancel = CancelOnDrop(token);
        worker
            .await
            .map_err(|_| Error::tool("session worker stopped unexpectedly"))?
    }

    #[cfg(feature = "wasm")]
    fn wake_budget_exceeded(&self, prompt: &str, snap: &crate::SessionState) -> bool {
        if snap.limits.max_rounds == 0 || snap.limits.max_context_bytes == 0 {
            return true;
        }
        if let Ok(model_vars) = self.state.model_variables() {
            let mut candidate = self
                .context
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if matches!(
                candidate.admit_user(SessionInput::text(prompt.to_owned()), &model_vars),
                Err(Error::Limit(_))
            ) || matches!(
                candidate.content(snap.limits.max_output_tokens),
                Err(Error::Limit(_))
            ) || candidate
                .measure()
                .is_ok_and(|measurement| measurement.bytes > snap.limits.max_context_bytes)
            {
                return true;
            }
        }
        self.state
            .view()
            .ok()
            .and_then(|view| {
                serde_json::from_value::<crate::context::ContextUsageProjection>(
                    view.get("context_usage")?.clone(),
                )
                .ok()
            })
            .is_some_and(|usage| usage.occupancy_percent >= 100.0)
    }

    #[cfg(not(feature = "wasm"))]
    fn stage_post_settlement_agent_wake(
        &self,
        _intent: Option<crate::runtime::lifecycle::StagedWakeIntent>,
        facts: &crate::runtime::lifecycle::TurnCompletionFacts,
        _turn_cancelled: bool,
    ) {
        self.record_wake_evaluation(facts, false, false, None, None, None);
    }

    #[cfg(feature = "wasm")]
    fn stage_post_settlement_agent_wake(
        self: &Arc<Self>,
        intent: Option<crate::runtime::lifecycle::StagedWakeIntent>,
        facts: &crate::runtime::lifecycle::TurnCompletionFacts,
        turn_cancelled: bool,
    ) {
        use crate::admission::inbox::EnqueueWakeOutcome;
        use crate::runtime::lifecycle::WakeVetoReason;

        let Some(intent) = intent else {
            self.record_wake_evaluation(facts, false, false, None, None, None);
            return;
        };
        let Some(binding) = self.runtime.agent_binding() else {
            return;
        };
        let Ok(policy) = self.runtime.permission_controller().snapshot() else {
            return;
        };
        if binding.component() != intent.binding_identity || policy.config.agent != intent.agent_id
        {
            return;
        }
        let snap = self.state();
        let Some(comm) = snap.communication.as_ref().filter(|comm| {
            comm.identity.interaction == crate::state::communication::SessionInteraction::Persistent
        }) else {
            return;
        };
        let current_turn = snap.turn_id.unwrap_or(snap.last_turn_id);
        if snap.epoch_id != intent.epoch_id || current_turn != intent.turn_id {
            return;
        }
        let operation_id = format!("agent-wake:{}:{}", intent.epoch_id, intent.turn_id);
        if snap
            .last_agent_wake
            .as_ref()
            .is_some_and(|r| r.operation_id == operation_id)
        {
            return;
        }

        let reason_key = intent
            .reason
            .clone()
            .unwrap_or_else(|| intent.prompt.clone());
        let vars_rev = self.state.variables_revision();

        // Strict non-overridable Veto Order:
        // Cancelled -> InboxPreempted -> MaxWakeupsReached -> BudgetExceeded -> StuckDetected.
        if turn_cancelled
            || self.closed.load(Ordering::Acquire)
            || self.replacing.load(Ordering::Acquire)
            || self.faulted.load(Ordering::Acquire)
        {
            self.record_wake_evaluation(
                facts,
                true,
                false,
                Some(WakeVetoReason::Cancelled),
                intent.reason,
                Some(&operation_id),
            );
            return;
        }

        let preempted = self
            .inbox
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .has_preempting_work();
        if preempted {
            self.record_wake_evaluation(
                facts,
                true,
                false,
                Some(WakeVetoReason::InboxPreempted),
                intent.reason,
                Some(&operation_id),
            );
            return;
        }
        if snap.limits.max_consecutive_agent_wakes == 0
            || snap.consecutive_agent_wakes >= snap.limits.max_consecutive_agent_wakes
        {
            self.record_wake_evaluation(
                facts,
                true,
                false,
                Some(WakeVetoReason::MaxWakeupsReached),
                intent.reason,
                Some(&operation_id),
            );
            return;
        }
        if self.wake_budget_exceeded(&intent.prompt, &snap) {
            self.record_wake_evaluation(
                facts,
                true,
                false,
                Some(WakeVetoReason::BudgetExceeded),
                intent.reason,
                Some(&operation_id),
            );
            return;
        }
        if self
            .wake_stuck_tracker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .observe_turn(
                facts.tool_calls_executed,
                &reason_key,
                &facts.last_assistant_text,
                vars_rev,
            )
        {
            self.record_wake_evaluation(
                facts,
                true,
                false,
                Some(WakeVetoReason::StuckDetected),
                intent.reason,
                Some(&operation_id),
            );
            return;
        }

        let span_anchor = self.auditor.observes_lifecycle().then(|| {
            crate::observation::lifecycle::WakeSpanAnchor {
                span_id: microcrab_auditor::next_span_id(),
                epoch: intent.epoch_id,
                origin_turn_id: intent.turn_id,
            }
        });
        let enqueue_result = {
            let mut inbox = self.inbox.state.lock().unwrap_or_else(|e| e.into_inner());
            inbox.enqueue_agent_wake(crate::admission::inbox::AgentWakeEntry {
                id: 0,
                operation_id: operation_id.clone(),
                agent_id: intent.agent_id,
                source_agent_id: comm.identity.agent_id.to_string(),
                binding_identity: intent.binding_identity,
                origin_epoch_id: intent.epoch_id,
                origin_turn_id: intent.turn_id,
                prompt: intent.prompt,
                claimed: false,
                span_anchor,
            })
        };

        match enqueue_result {
            Ok(EnqueueWakeOutcome::Enqueued) => {
                if let Some(anchor) = span_anchor {
                    crate::observation::lifecycle::emit_wake_started(
                        self.auditor.as_ref(),
                        anchor,
                        self.state.processes().session_id(),
                        self.lifecycle_subagent_id().as_deref(),
                        &operation_id,
                    );
                }
                self.record_wake_evaluation(facts, true, true, None, intent.reason, None);
                self.inbox.changed.notify_one();
                self.start_inbox_dispatcher();
            }
            Ok(EnqueueWakeOutcome::Preempted) => {
                self.record_wake_evaluation(
                    facts,
                    true,
                    false,
                    Some(WakeVetoReason::InboxPreempted),
                    intent.reason,
                    Some(&operation_id),
                );
            }
            Ok(EnqueueWakeOutcome::Duplicate) => {
                self.record_wake_evaluation(facts, true, false, None, intent.reason, None);
            }
            Err(error) => {
                tracing::warn!(
                    reason = %error.diagnostic_reason(),
                    %operation_id,
                    "Failed to enqueue post-settlement agent wake"
                );
                let veto =
                    matches!(&error, Error::Limit(_)).then_some(WakeVetoReason::BudgetExceeded);
                self.record_wake_evaluation(
                    facts,
                    true,
                    false,
                    veto,
                    intent.reason,
                    veto.map(|_| operation_id.as_str()),
                );
            }
        }
    }
    #[expect(
        clippy::too_many_arguments,
        reason = "Turn orchestration carries distinct input, cancellation, routing and durable carrier admission facts"
    )]
    async fn run_turn(
        &self,
        input: Option<SessionInput>,
        cancellation: CancellationToken,
        admitted: &mut bool,
        start_rejected: &mut bool,
        events: Option<tokio::sync::mpsc::Sender<crate::ModelEvent>>,
        queued: Option<u64>,
        framework: bool,
        submission_operation_id: Option<String>,
        admission_resolver: Option<&dyn crate::InputAdmissionResolver>,
        user_source: Option<microcrab_generate_transport::UserSource>,
        user_target: Option<bool>,
        carrier_run: Vec<crate::admission::inbox::IdleCarrier>,
        agent_wake: Option<&crate::admission::inbox::AgentWakeEntry>,
        model_admission: Option<&crate::PreparedModelAdmission>,
        staged_slash_control: Option<&StagedSlashControl>,
        review_commands: &str,
        pending_slash: Option<crate::runtime::slash::PendingSlashSettlement>,
    ) -> Result<TurnOutcome, Error> {
        if let Some(wake) = agent_wake {
            #[cfg(feature = "wasm")]
            if self
                .runtime
                .agent_binding()
                .is_none_or(|binding| binding.component() != wake.binding_identity)
            {
                return Err(Error::config("agent wake binding is no longer active"));
            }
            let snap = self.state();
            if snap
                .communication
                .as_ref()
                .is_none_or(|c| c.identity.agent_id.as_str() != wake.source_agent_id)
            {
                return Err(Error::config(
                    "agent wake communication identity is no longer active",
                ));
            }
            if snap
                .last_agent_wake
                .as_ref()
                .is_some_and(|r| r.operation_id == wake.operation_id)
                || snap.limits.max_consecutive_agent_wakes == 0
                || snap.consecutive_agent_wakes >= snap.limits.max_consecutive_agent_wakes
            {
                return Err(Error::config(
                    "agent wake budget exhausted or already delivered",
                ));
            }
        }
        if input.is_some()
            && let Some(targeted) = user_target
        {
            self.require_user_input(targeted)?;
        }
        // Only a prepared retry can be superseded by a new input. A pending
        // registration or route change cannot settle an unfinished round.
        if input.is_some() && self.has_continuation() && !self.retry_ready() {
            return Err(Error::config(
                "resume or recover before submitting a new turn",
            ));
        }
        self.model_retry_ready.store(false, Ordering::Release);
        if input.is_none() && cancellation.is_cancelled() {
            // The retry never entered Runtime and has no new effects. Preserve
            // the previously prepared durable boundary without claiming a new one.
            return Err(Error::Cancelled);
        }
        self.auto_compaction_interrupted
            .store(false, Ordering::SeqCst);
        // Epoch overflow is an admission failure, before even Host-backed input resolution.
        if input.is_some() {
            self.context
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .next_model_epoch()?;
        }
        let input = match input {
            Some(input) => {
                let mut resolve_guard = crate::observation::lifecycle::LifecycleSpanGuard::start(
                    self.auditor.as_ref(),
                    microcrab_auditor::LifecycleSpanKind::Resolve,
                    || crate::observation::lifecycle::SpanMeta {
                        session_id: Some(self.state.processes().session_id().to_owned()),
                        subagent_id: self.lifecycle_subagent_id(),
                        epoch: Some(self.state().epoch_id),
                        hook_name: Some("input_prepare".into()),
                        ..Default::default()
                    },
                );
                let prepared_input = crate::admission::input::prepare(
                    input,
                    self.host.as_deref(),
                    self.attachment_resolver.as_deref(),
                    self.state.processes().session_id(),
                    cancellation.clone(),
                )
                .await;
                resolve_guard.finish_result(&prepared_input);
                Some(prepared_input?)
            }
            None => None,
        };
        self.compact_boundary_aborted
            .store(false, Ordering::Release);
        let route_changed = if input.is_some() {
            *self
                .pending_self_compact
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
            self.self_compacted_this_turn
                .store(false, Ordering::Release);
            self.rename_requested_this_turn
                .store(false, Ordering::Release);
            match &self.route {
                Some(route) => match route.prepare().await? {
                    None => false,
                    Some(effect) if effect == crate::ConfigurationEffect::MODEL_SELECTION => true,
                    Some(_) => {
                        return Err(Error::config(
                            "route owner returned an unsupported admission effect",
                        ));
                    }
                },
                None => false,
            }
        } else {
            false
        };
        let external_catalog = if input.is_some() {
            self.mode_config
                .pending_tools
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
                .filter(|(generation, _)| {
                    *generation != self.mode_config.applied_tools.load(Ordering::Acquire)
                })
        } else {
            None
        };
        #[allow(unused_mut)]
        let mut catalog = if let Some(prepared) = model_admission {
            let mut candidate = self
                .context
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let managed_changed =
                self.model_catalog_candidate(&mut candidate, prepared, self.has_continuation())?;
            if managed_changed || external_catalog.is_some() {
                let external = external_catalog.as_ref().map(|(_, tools)| tools.clone());
                let registry = self.model_registry(prepared, external)?;
                if external_catalog.is_some() {
                    candidate.replace_tools_for_environment(registry.definitions())?;
                }
                Some((registry, candidate))
            } else {
                None
            }
        } else if let Some((_, tools)) = &external_catalog {
            let registry = self.runtime.prepare_external_tools(tools.clone())?;
            let mut candidate = self
                .context
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            candidate.replace_tools_for_environment(registry.definitions())?;
            Some((registry, candidate))
        } else {
            None
        };
        #[cfg(feature = "wasm")]
        let refresh_guard =
            if let (Some(_), Some(candidate)) = (&external_catalog, catalog.as_mut()) {
                self.prepare_agent_refresh(candidate).await?
            } else {
                None
            };
        if input.is_none() && catalog.is_some() {
            return Err(Error::config("no suspended round continuation"));
        }
        if let Some(input) = &input {
            let mut preview_context = match &catalog {
                Some((_, candidate)) => candidate.clone(),
                None => self
                    .context
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone(),
            };
            if self.has_continuation()
                && !self.retry_ready()
                && (catalog.is_some() || route_changed || preview_context.pending_epoch())
            {
                return Err(Error::config(
                    "resolve the prepared retry before switching the model or catalog",
                ));
            }
            if route_changed {
                preview_context.prepare_protocol_epoch()?;
            }
            self.state
                .refresh_writable_references(cancellation.clone())
                .await?;
            let preview = self.state.preview();
            if let Some(staged) = staged_slash_control {
                preview.validate_control_witness(&staged.original, false)?;
                preview.apply_staged_control(&staged.candidate);
            }
            preview.set_short_model_refs(crate::runtime::tool::short_model_refs(
                preview_context.frozen_tools(),
            ));
            preview.install_switch_mode_availability(switch_mode_available(
                self.kind,
                preview_context.frozen_tools(),
            ));
            if preview_context.pending_epoch() {
                preview.refresh_preview(Boundary::EpochEnded)?;
                preview_context.materialize_epoch()?;
                preview.set_context_usage(None);
                preview.update(|state| {
                    state.epoch_id = preview_context.epoch();
                    state.turn_id = None;
                    state.round_id = None;
                    state.last_turn_id = 0;
                    state.dialogue_turn = None;
                    state.dialogue_turn_live = false;
                });
                preview.refresh_preview(Boundary::EpochStarted)?;
            }
            preview.apply_change(input.variables.clone())?;
            let turn = preview
                .snapshot()
                .last_turn_id
                .checked_add(1)
                .ok_or_else(|| {
                    crate::budget::reject(crate::LimitKind::Arithmetic, "turn counter overflow")
                })?;
            preview.update(|state| {
                state.turn_id = Some(turn);
                state.round_id = None;
                state.last_turn_id = turn;
            });
            preview.refresh_preview(Boundary::TurnStarted)?;
            if framework {
                preview_context.admit_framework(input.clone(), &preview.model_variables()?)?;
            } else {
                let mut preview_input = input.clone();
                if user_source.is_none() {
                    crate::runtime::vault_projection::normalize_inbound_session_input(
                        &preview,
                        &mut preview_input,
                    );
                }
                preview_context.admit_user_with_source_and_important(
                    preview_input,
                    &preview.model_variables()?,
                    user_source.clone(),
                    None,
                )?;
            }
            preview.update(|state| state.round_id = Some(1));
            preview.refresh_preview(Boundary::RoundStarted)?;
            preview_context.synchronize_state(&preview.model_variables()?)?;
            preview_context.content(preview.snapshot().limits.max_output_tokens)?;
        }
        self.initialize(&cancellation).await?;
        // Capture the retry's identity before a route or Epoch change can reset it.
        // No notification is due until the replacement admission is acknowledged.
        let superseded = (input.is_some()
            && self.has_lifecycle_subscriber(LifecycleEventKind::OnTurnEnded)
            && self.retry_ready())
        .then(|| {
            let previous = self.state();
            TurnEndedEvent {
                epoch_id: previous.epoch_id,
                turn_id: previous.turn_id.unwrap_or(previous.last_turn_id),
                outcome: TurnSettlement::Cancelled,
            }
        });
        let continuation = self
            .navigation
            .continuation
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .filter(|value| {
                input.is_none() || (!value.request_prepared && !value.state_observation_pending)
            });
        let mut context = self
            .context
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut admission_transition = FaultOnDrop {
            faulted: &self.faulted,
            armed: false,
        };
        let mut new_turn = None;
        let mut communication_admission = None;
        let reply_store = !carrier_run.is_empty()
            && self
                .communication
                .dialogue_reply_store
                .lock()
                .await
                .is_some();
        let mut entered_epoch = false;
        if let Some(input) = input {
            if continuation.is_some() {
                return Err(Error::config(
                    "resume or recover before submitting a new turn",
                ));
            }
            if cancellation.is_cancelled() {
                return Err(Error::Cancelled);
            }
            // Validate the proposed Epoch before publishing a catalog, switching
            // the route or settling dialogues owned by the current Epoch.
            if let Some((_, candidate)) = &catalog {
                context = candidate.clone();
            }
            if route_changed {
                context.prepare_protocol_epoch()?;
            }
            let epoch_guard =
                (catalog.is_some() || route_changed || context.pending_epoch()).then(|| {
                    crate::observation::lifecycle::LifecycleSpanGuard::start(
                        self.auditor.as_ref(),
                        microcrab_auditor::LifecycleSpanKind::EpochPreparation,
                        || crate::observation::lifecycle::SpanMeta {
                            session_id: Some(self.state.processes().session_id().to_owned()),
                            subagent_id: self.lifecycle_subagent_id(),
                            epoch: Some(context.epoch()),
                            hook_name: Some("admission_epoch".into()),
                            ..Default::default()
                        },
                    )
                });
            let epoch_prep: Result<(), Error> = async {
                #[cfg(feature = "wasm")]
                let refresh_guard = refresh_guard;
                #[cfg(feature = "wasm")]
                let refresh = refresh_guard.as_ref().map(|(_, refresh)| refresh);
                #[cfg(not(feature = "wasm"))]
                let refresh = None;
                let mut epoch_hook = None;
                if context.pending_epoch() {
                    let next_epoch = context.next_model_epoch()?;
                    let reason = context
                        .pending_epoch_reason()
                        .unwrap_or(microcrab_agent_types::EpochReason::Compact);
                    self.state
                        .refresh_references_async(cancellation.clone())
                        .await?;
                    epoch_hook = self
                        .prepare_epoch_hook(
                            crate::inner::lifecycle::EnterEpochEvent {
                                epoch_id: next_epoch,
                                reason,
                            },
                            &cancellation,
                            None,
                        )
                        .await?;
                }
                // Epoch/catalog updates can discard the live Turn coordinates.
                // Secure an old dialogue before changing that baseline.
                if (catalog.is_some() || route_changed || context.pending_epoch())
                    && let Err(error) = self
                        .settle_live_external_dialogues(DialogueTerminalReason::Interrupted)
                        .await
                {
                    self.faulted.store(true, Ordering::Release);
                    return Err(error);
                }
                if catalog.is_some() || route_changed {
                    admission_transition.armed = true;
                    *admitted = true;
                }
                if route_changed {
                    self.route
                        .as_ref()
                        .expect("changed route has an admission owner")
                        .apply(context.next_model_epoch()?)?;
                }
                let entering_epoch = context.pending_epoch();
                entered_epoch |= entering_epoch;
                if entering_epoch {
                    admission_transition.armed = true;
                    *admitted = true;
                    self.boundary(Boundary::EpochEnded, &cancellation).await?;
                    context.materialize_epoch()?;
                }
                if let Some((registry, _)) = catalog {
                    self.apply_catalog(registry, context.clone(), epoch_hook, refresh)
                        .await?;
                    if let Some((generation, _)) = &external_catalog {
                        self.mode_config
                            .applied_tools
                            .store(*generation, Ordering::Release);
                    }
                } else if entering_epoch {
                    let _fence = self.endpoint.fence().await?;
                    self.commit_epoch_entry_fenced(
                        &context,
                        self.state.recovery_snapshot(),
                        epoch_hook,
                        self.state.agent_metadata(),
                    )
                    .await?;
                }
                #[cfg(feature = "wasm")]
                drop(refresh_guard);
                if entering_epoch {
                    self.state
                        .update(|state| state.enter_epoch(context.epoch()));
                    self.admitted_inputs
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .reset_for_epoch(context.epoch());
                    *self.context.lock().unwrap_or_else(|e| e.into_inner()) = context.clone();
                    self.journal
                        .retire_file_versions(self.state.processes().session_id())
                        .await?;
                    self.sync_context_usage(&context)?;
                    self.boundary(Boundary::EpochStarted, &cancellation).await?;
                }
                Ok(())
            }
            .await;
            if let Some(mut guard) = epoch_guard {
                guard.set_epoch(Some(context.epoch()));
                guard.finish_result(&epoch_prep);
            }
            epoch_prep?;
            // A route/environment epoch or recovery refresh needs its own entry
            // baseline. Resume never takes this path: existing semantic work and
            // invocation identity remain intact until the next new admission.
            let initial_required = *self
                .navigation
                .epoch
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                != Some(context.epoch());
            if initial_required {
                self.persist_initial(&context).await?;
            }
            // Any environment/route transition now has its acknowledged entry
            // baseline. New-input observation retries cannot fault that commit.
            admission_transition.armed = false;
            *admitted = false;
            let injection = crate::observation::hooks::intervene_input(
                self.auditor.as_ref(),
                &self.state,
                &input,
                &cancellation,
            )
            .await?;
            let mut changes = input.variables.clone();
            changes.overlay(&injection.variables);
            communication_admission = if carrier_run.is_empty() {
                None
            } else {
                Some(self.communication.transaction.lock().await)
            };
            let fence = self.endpoint.fence().await?;
            if cancellation.is_cancelled() {
                return Err(Error::Cancelled);
            }
            let mut resolve_guard = crate::observation::lifecycle::LifecycleSpanGuard::start(
                self.auditor.as_ref(),
                microcrab_auditor::LifecycleSpanKind::Resolve,
                || crate::observation::lifecycle::SpanMeta {
                    session_id: Some(self.state.processes().session_id().to_owned()),
                    subagent_id: self.lifecycle_subagent_id(),
                    epoch: Some(context.epoch()),
                    hook_name: Some("turn_admission".into()),
                    ..Default::default()
                },
            );
            let resolved = crate::admission::embedding::resolve(
                admission_resolver,
                crate::InputAdmissionBoundary::Turn,
                &input,
                &cancellation,
            )
            .await;
            resolve_guard.finish_result(&resolved);
            let prepared = resolved?;
            changes.overlay(&prepared.variables);
            let mut staged = None;
            for _ in 0..3 {
                let original = self.state.preview();
                let original_snap = original.snapshot();
                if let Some(wake) = agent_wake {
                    if original_snap
                        .communication
                        .as_ref()
                        .is_none_or(|c| c.identity.agent_id.as_str() != wake.source_agent_id)
                    {
                        return Err(Error::config(
                            "agent wake communication identity is no longer active",
                        ));
                    }
                    if original_snap
                        .last_agent_wake
                        .as_ref()
                        .is_some_and(|r| r.operation_id == wake.operation_id)
                        || original_snap.limits.max_consecutive_agent_wakes == 0
                        || original_snap.consecutive_agent_wakes
                            >= original_snap.limits.max_consecutive_agent_wakes
                    {
                        return Err(Error::config(
                            "agent wake budget exhausted or already delivered",
                        ));
                    }
                }
                if let Some(targeted) = user_target {
                    self.require_user_input_snapshot(&original_snap, targeted)?;
                }
                if let Some(staged) = staged_slash_control {
                    original.validate_control_witness(&staged.original, entered_epoch)?;
                }
                let preview = original.preview();
                if let Some(staged) = staged_slash_control {
                    preview.apply_staged_control(&staged.candidate);
                }
                preview.apply_change(changes.clone())?;
                let turn_id = original_snap.last_turn_id.checked_add(1).ok_or_else(|| {
                    crate::budget::reject(crate::LimitKind::Arithmetic, "turn counter overflow")
                })?;
                preview.update(|state| {
                    state.turn_id = Some(turn_id);
                    state.round_id = None;
                    state.last_turn_id = turn_id;
                    state.dialogue_turn = None;
                    state.dialogue_turn_live = false;
                    if let Some(wake) = agent_wake {
                        state.consecutive_agent_wakes =
                            state.consecutive_agent_wakes.saturating_add(1);
                        state.last_agent_wake = Some(crate::AgentWakeReceipt {
                            epoch_id: wake.origin_epoch_id,
                            turn_id: wake.origin_turn_id,
                            operation_id: wake.operation_id.clone(),
                        });
                    } else if carrier_run.is_empty() && !framework && user_source.is_none() {
                        state.consecutive_agent_wakes = 0;
                    }
                });
                // TurnStarted owns reference refresh, but has no intervening hook.
                // Run its pure projection on the candidate; no State lock is held
                // across reference callbacks and failed admission commits nothing.
                let mut proj_guard = crate::observation::lifecycle::LifecycleSpanGuard::start(
                    self.auditor.as_ref(),
                    microcrab_auditor::LifecycleSpanKind::ToolProjection,
                    || crate::observation::lifecycle::SpanMeta {
                        session_id: Some(self.state.processes().session_id().to_owned()),
                        subagent_id: self.lifecycle_subagent_id(),
                        epoch: Some(context.epoch()),
                        turn: Some(turn_id),
                        hook_name: Some("turn_started".into()),
                        ..Default::default()
                    },
                );
                let refresh_res = preview.refresh(Boundary::TurnStarted);
                proj_guard.finish_result(&refresh_res);
                refresh_res?;
                let values = match preview.model_projection_attempt() {
                    Ok(values) => values,
                    Err(crate::policy::PermissionError::StalePolicy) => continue,
                    Err(error) => return Err(crate::state::access::projection_error(error)),
                };
                let mut candidate = context.clone();
                if !carrier_run.is_empty() {
                    let carriers =
                        self.stage_carrier_run(&preview, &carrier_run, turn_id, reply_store)?;
                    candidate.admit_carriers(carriers, &values)?;
                } else if framework {
                    candidate.admit_framework(input.clone(), &values)?;
                } else {
                    let mut canonical_input = input.clone();
                    crate::runtime::vault_projection::normalize_inbound_session_input(
                        &preview,
                        &mut canonical_input,
                    );
                    candidate.admit_user_with_source_and_important(
                        canonical_input,
                        &values,
                        user_source.clone(),
                        prepared.important.clone(),
                    )?;
                }
                if prepared.important.is_some() || prepared.variables != Default::default() {
                    // The settled request includes the real round-start frame;
                    // count it together with the trusted overlay and escaped notice.
                    let mut request_preview = candidate.clone();
                    let round_preview = preview.preview();
                    round_preview.update(|state| state.round_id = Some(1));
                    round_preview.refresh_preview(Boundary::RoundStarted)?;
                    request_preview.synchronize_state(&round_preview.model_variables()?)?;
                    microcrab_generate_transport::render_ast(
                        &request_preview
                            .content(round_preview.snapshot().limits.max_output_tokens)?,
                    )?;
                }
                if cancellation.is_cancelled() {
                    return Err(Error::Cancelled);
                }
                // Only displace a resumable Turn after this input has a valid
                // candidate. Rebuild under the new authority after settlement.
                if self.state.live_dialogue_turn().is_some() {
                    if let Err(error) = self
                        .settle_live_external_dialogues(DialogueTerminalReason::Interrupted)
                        .await
                    {
                        self.faulted.store(true, Ordering::Release);
                        return Err(error);
                    }
                    continue;
                }
                if self.state.commit_input(&original, &preview) {
                    staged = Some(candidate);
                    new_turn = Some(turn_id);
                    break;
                }
            }
            let candidate = staged.ok_or(Error::StateObservationConflict)?;
            // From here the admitted State and input belong to one transition;
            // only failure of its durable acknowledgement faults the Session.
            admission_transition.armed = true;
            *admitted = true;
            self.navigation
                .continuation
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            *self
                .active_pending_slash
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = pending_slash.clone();
            self.turn_tool_calls_executed.store(0, Ordering::Release);
            context = candidate;
            prepared.commit();
            drop(fence);
            if let Some(turn_id) = new_turn {
                use crate::admission::inbox::IdleCarrier;
                use microcrab_generate_transport::UserSource;

                let source = match carrier_run.first() {
                    Some(IdleCarrier::Accepted(entry)) => Some(&entry.source),
                    Some(IdleCarrier::Framework(_)) => Some(&UserSource::Framework),
                    None => user_source.as_ref(),
                };
                let leading_origin = if agent_wake.is_some() {
                    "agent_wake"
                } else {
                    match source {
                        Some(UserSource::Agent { .. }) => "agent",
                        Some(UserSource::External { .. }) => "external",
                        Some(UserSource::Framework) => "framework",
                        None if framework => "framework",
                        None => "user",
                    }
                };
                let wake_parent =
                    agent_wake.map(|wake| crate::runtime::lifecycle::TurnWakeParentFact {
                        origin_epoch_id: wake.origin_epoch_id,
                        origin_turn_id: wake.origin_turn_id,
                        operation_id: wake.operation_id.clone(),
                    });
                let baseline_generation = context.baseline_generation();
                let (ctx_epoch, ctx_items) = context.admitted_items();
                if let Some(ps) = pending_slash
                    .as_ref()
                    .filter(|ps| ps.generated_part_count > 0)
                    && leading_origin == "user"
                    && let Some((
                        item_index,
                        microcrab_generate_transport::ContentItem::User { source: None, .. },
                    )) = ctx_items.iter().enumerate().next_back()
                {
                    let prefix = crate::state::SlashItemPrefix {
                        epoch_id: ctx_epoch,
                        baseline_generation,
                        item_index: item_index as u64,
                        generated_part_count: ps.generated_part_count,
                        review_commands: review_commands.to_owned(),
                        turn_id: Some(turn_id),
                    };
                    self.state
                        .update(|state| state.record_slash_item_prefix(prefix));
                }
                self.admitted_inputs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record_turn_initial(
                        ctx_epoch,
                        baseline_generation,
                        turn_id,
                        leading_origin,
                        wake_parent,
                        pending_slash.as_ref(),
                        submission_operation_id.clone(),
                        ctx_items,
                    );
            }
            crate::runtime::handler::RoundRecorder::observe_context(self, &context)?;
            if let Some(wake) = agent_wake {
                let acked = self
                    .inbox
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .acknowledge_agent_wake(&wake.operation_id);
                if let Some(anchor) = acked.and_then(|entry| entry.span_anchor) {
                    crate::observation::lifecycle::complete_wake_delivery(
                        self.auditor.as_ref(),
                        anchor,
                        self.state.processes().session_id(),
                        self.lifecycle_subagent_id().as_deref(),
                        new_turn,
                        microcrab_auditor::LifecycleSpanOutcome::Ok,
                        None,
                    );
                }
            } else if let Some(id) = queued {
                let mut inbox = self.inbox.state.lock().unwrap_or_else(|e| e.into_inner());
                if !carrier_run.is_empty() {
                    let notices = carrier_run
                        .iter()
                        .filter_map(|entry| match entry {
                            crate::admission::inbox::IdleCarrier::Framework(entry) => {
                                Some(entry.id)
                            }
                            _ => None,
                        })
                        .collect::<Vec<_>>();
                    inbox.acknowledge(&[], &notices);
                } else if framework {
                    inbox.acknowledge(&[], &[id]);
                } else {
                    inbox.acknowledge(&[id], &[]);
                }
            }
            if let Some(operation) = submission_operation_id.filter(|_| !framework) {
                let (epoch, items) = context.admitted_items();
                // The successful admit_user transaction appends exactly this final item.
                self.client
                    .observe_input_admitted(epoch, items, &[(items.len() - 1, operation)])
                    .await;
            }
        } else {
            if continuation.is_none() {
                return Err(Error::config("no suspended round continuation"));
            }
            *admitted = true;
        }
        if continuation.is_none() {
            // Pin route and admitted input durably before any provider effect.
            // No model request exists yet. Runtime owns the first prepared
            // continuation; a crash here must permit a fresh new Turn.
            if self.route.is_some()
                || !carrier_run.is_empty()
                || superseded.is_some()
                || agent_wake.is_some()
            {
                self.persist(&context, None).await?;
            }
        }
        if !carrier_run.is_empty() {
            let accepted = carrier_run
                .iter()
                .filter_map(|entry| match entry {
                    crate::admission::inbox::IdleCarrier::Accepted(entry) => {
                        Some(entry.operation_id.clone())
                    }
                    _ => None,
                })
                .collect::<Vec<_>>();
            self.acknowledge_carrier_run_locked(&accepted).await?;
        }
        if continuation.is_none() && !carrier_run.is_empty() {
            // Only the successfully acknowledged owning admission can mint live
            // reply authority; checkpoint recovery retains the evidence alone.
            self.state
                .update(|state| state.dialogue_turn_live = state.dialogue_turn.is_some());
        }
        drop(communication_admission);
        if continuation.is_none()
            && !carrier_run.is_empty()
            && let Err(error) = self.open_external_dialogues().await
        {
            // No acknowledged live reply authority after a failed Open. An
            // exact recovered admission can reconcile storage later.
            self.state.update(|state| state.dialogue_turn_live = false);
            return Err(error);
        }
        admission_transition.armed = false;
        if let Some(previous) = superseded
            && !self.closed.load(Ordering::Acquire)
            && !self.faulted.load(Ordering::Acquire)
        {
            self.notify_lifecycle_event(
                crate::inner::lifecycle::LifecycleEvent::OnTurnEnded(previous),
                &CancellationToken::new(),
            )
            .await;
        }
        if let Some(turn_id) = new_turn
            && self.has_lifecycle_subscriber(LifecycleEventKind::OnTurnStarted)
        {
            use crate::admission::inbox::IdleCarrier;
            use crate::runtime::lifecycle::{LifecycleEvent, TurnOrigin, TurnStartedEvent};
            use microcrab_generate_transport::UserSource;

            // A carrier batch uses the leading input, not the queue's framework flag.
            let source = match carrier_run.first() {
                Some(IdleCarrier::Accepted(entry)) => Some(&entry.source),
                Some(IdleCarrier::Framework(_)) => Some(&UserSource::Framework),
                None => user_source.as_ref(),
            };
            let origin = match source {
                Some(UserSource::Agent { .. }) => TurnOrigin::Agent,
                Some(UserSource::External { .. }) => TurnOrigin::External,
                Some(UserSource::Framework) => TurnOrigin::Framework,
                None if framework => TurnOrigin::Framework,
                None => TurnOrigin::User,
            };
            if let Err(error) = self
                .dispatch_lifecycle_event(
                    LifecycleEvent::OnTurnStarted(TurnStartedEvent {
                        epoch_id: context.epoch(),
                        turn_id,
                        origin,
                    }),
                    &cancellation,
                    None,
                )
                .await
            {
                // Only the Guest's validated negative response settles this admitted
                // Turn cleanly. A trap or failed staged commit has no such receipt.
                *start_rejected = matches!(&error, Error::ToolFailure(_));
                return Err(error);
            }
        }
        if continuation
            .as_ref()
            .is_some_and(|value| value.request_prepared)
            && cancellation.is_cancelled()
        {
            *admitted = false;
            return Err(Error::Cancelled);
        }
        if let Some(cont) = continuation.as_ref() {
            self.sync_continuation_turn_state(&context, Some(cont));
        } else {
            *self
                .turn_context_cursor
                .lock()
                .unwrap_or_else(|e| e.into_inner()) =
                (context.epoch(), context.admitted_items().1.len());
            if agent_wake.is_none() && carrier_run.is_empty() && !framework && user_source.is_none()
            {
                self.wake_stuck_tracker
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .reset();
            }
        }
        let _measurement = LiveMeasurementGuard(self);
        let outcome = self
            .runtime
            .execute_live(
                &self.state,
                &mut context,
                self.client.as_ref(),
                self.auditor.as_ref(),
                cancellation,
                self,
                continuation,
                events,
            )
            .await;
        for call_id in context.pending_call_ids() {
            context.append_tool_result(
                call_id,
                "{\"error\":\"interrupted; execution outcome may be unknown\"}".into(),
            )?;
        }
        *self.context.lock().unwrap_or_else(|e| e.into_inner()) = context;
        outcome
    }

    pub(super) fn refresh_turn_ended_projection(&self) {
        let proj_guard = crate::observation::lifecycle::LifecycleSpanGuard::start(
            self.auditor.as_ref(),
            microcrab_auditor::LifecycleSpanKind::ToolProjection,
            || crate::observation::lifecycle::SpanMeta {
                session_id: Some(self.state.processes().session_id().to_owned()),
                subagent_id: self.lifecycle_subagent_id(),
                epoch: Some(self.state().epoch_id),
                turn: self.state().turn_id,
                hook_name: Some("turn_ended".into()),
                ..Default::default()
            },
        );
        let projection =
            std::panic::catch_unwind(AssertUnwindSafe(|| self.state.refresh(Boundary::TurnEnded)));
        let projection_error = match projection {
            Ok(Ok(())) => {
                proj_guard.complete(microcrab_auditor::LifecycleSpanOutcome::Ok, None);
                None
            }
            Ok(Err(error)) => {
                proj_guard.complete(
                    microcrab_auditor::LifecycleSpanOutcome::Error,
                    Some("reference_projection"),
                );
                Some(error.diagnostic_reason())
            }
            Err(_) => {
                proj_guard.complete(
                    microcrab_auditor::LifecycleSpanOutcome::Error,
                    Some("reference_projection_panicked"),
                );
                Some("reference projection panicked".to_owned())
            }
        };
        if let Some(reason) = projection_error {
            tracing::warn!(%reason, "Turn-ended State projection failed");
            if let Err(error) = self.state.refresh_preview(Boundary::TurnEnded) {
                tracing::warn!(reason = %error.diagnostic_reason(), "Turn-ended State counter projection failed");
            }
        }
    }
}

#[cfg(test)]
mod reservation_tests {
    use super::OperationReservation;
    use std::sync::Arc;
    use tokio::sync::Mutex;

    #[tokio::test]
    async fn late_model_admission_survives_either_owner_finishing_first() {
        for worker_first in [true, false] {
            let operation = Arc::new(Mutex::new(()));
            let foreground = Arc::new(Mutex::new(()));
            let worker = OperationReservation::from_guards(
                operation.clone().lock_owned().await,
                foreground.clone().lock_owned().await,
            );
            let settlement = worker.locks.clone();
            assert!(worker.model_admission().is_none());
            let marker = Arc::new(());
            let observed = Arc::downgrade(&marker);
            let prepared = crate::PreparedModelAdmission::new(Box::new(marker), None);
            assert!(worker.locks.model_admission.set(prepared).is_ok());
            if worker_first {
                drop(worker);
                assert!(observed.upgrade().is_some());
                drop(settlement);
            } else {
                drop(settlement);
                assert!(observed.upgrade().is_some());
                drop(worker);
            }
            assert!(observed.upgrade().is_none());
            assert!(operation.try_lock().is_ok());
            assert!(foreground.try_lock().is_ok());
        }
    }
}
