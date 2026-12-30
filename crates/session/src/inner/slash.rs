//! Agent Guest slash batch preparation, deferred execution, and direct settlement.
use super::*;
use crate::runtime::lifecycle::{LifecycleEventKind, TurnEndedEvent, TurnSettlement};
use crate::{SessionInput, state::communication::reply::DialogueTerminalReason};

pub(crate) struct StagedSlashControl {
    pub(crate) original: crate::State,
    pub(crate) candidate: crate::State,
}

pub(crate) enum PreparedAgentSlash {
    Busy {
        epoch_id: u64,
        turn_id: u64,
        invocations: Vec<crate::runtime::slash::SlashInvocation>,
        output: String,
        control_outputs: Vec<crate::runtime::slash::SlashControlOutput>,
        rejected: bool,
    },
    IdleDeferred {
        canonical_commands: Vec<crate::runtime::slash::SlashInvocation>,
        user_input: Option<SessionInput>,
        reservation: Box<OperationReservation>,
    },
}

pub(crate) struct DeferredSlashActiveGuard {
    inner: Arc<SessionInner>,
    armed: bool,
}

impl DeferredSlashActiveGuard {
    fn disarm(&mut self) {
        if self.armed {
            self.armed = false;
            *self.inner.active.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
    }
}

impl Drop for DeferredSlashActiveGuard {
    fn drop(&mut self) {
        if self.armed {
            self.armed = false;
            *self.inner.active.lock().unwrap_or_else(|e| e.into_inner()) = None;
            self.inner.publish_activity();
            self.inner.inbox.changed.notify_one();
        }
    }
}

pub(crate) struct DirectSlashSettlement {
    pub(crate) invocations: Vec<crate::runtime::slash::SlashInvocation>,
    pub(crate) output: String,
    pub(crate) control_outputs: Vec<crate::runtime::slash::SlashControlOutput>,
    pub(crate) visibility: crate::TurnContextVisibility,
    pub(crate) rejected: bool,
    pub(crate) staged_control: Option<StagedSlashControl>,
}

impl SessionInner {
    pub(crate) async fn list_slash_commands(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<Vec<crate::SlashCommandSpec>, Error> {
        self.ensure_open()?;
        #[cfg(feature = "wasm")]
        if let Some(binding) = self.runtime.agent_binding() {
            return binding.list_slash_commands(&self.state, cancellation).await;
        }
        #[cfg(not(feature = "wasm"))]
        let _ = cancellation;
        Ok(Vec::new())
    }

    pub(crate) async fn prepare_agent_slash_batch(
        self: &Arc<Self>,
        commands: Vec<crate::runtime::slash::SlashInvocation>,
        user_input: Option<SessionInput>,
        operation_id: Option<String>,
        cancellation: &CancellationToken,
    ) -> Result<PreparedAgentSlash, Error> {
        crate::runtime::slash::validate_slash_inputs(&commands, user_input.as_ref())?;
        if let Some(ref input) = user_input {
            crate::state::access::validate_change(&input.variables)?;
        }

        self.ensure_open()?;
        #[cfg(not(feature = "wasm"))]
        {
            let _ = (operation_id, cancellation);
            return Err(Error::config(
                "agent slash commands require wasm feature support",
            ));
        }
        #[cfg(feature = "wasm")]
        {
            use crate::runtime::slash::{
                ComposedSlashBatch, ResolvedSlashDirective, SlashRequest, SlashTurnDirective,
            };
            let Some(binding) = self.runtime.agent_binding().cloned() else {
                return Err(Error::config(
                    "active Session has no WASM Agent installed for slash execution",
                ));
            };
            let catalog = binding
                .list_slash_commands(&self.state, cancellation)
                .await?;
            let mut canonical_commands = Vec::with_capacity(commands.len());
            let mut all_busy_safe = true;
            for mut cmd in commands {
                let Some(spec) = catalog
                    .iter()
                    .find(|entry| entry.name.eq_ignore_ascii_case(cmd.command.trim()))
                else {
                    return Err(Error::config_with_private(
                        "unknown agent slash command",
                        format!("unknown agent slash command `/{}`", cmd.command),
                    ));
                };
                cmd.command = spec.name.clone();
                all_busy_safe &= spec.allow_while_busy;
                canonical_commands.push(cmd);
            }

            let batch_len = u32::try_from(canonical_commands.len())
                .map_err(|_| Error::config("slash batch length exceeds u32"))?;

            match self.reserve().await {
                Err(Error::Busy) => {
                    if user_input.is_some() || !all_busy_safe {
                        return Err(Error::Busy);
                    }
                    self.ensure_model_open()?;
                    let snap = self.state();
                    let epoch_id = snap.epoch_id;
                    let turn_id = snap.turn_id.unwrap_or(snap.last_turn_id);
                    let prior_watermark = self
                        .admitted_inputs
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .latest_direct_input_watermark
                        .clone();
                    let base_facts = crate::runtime::slash::SlashBatchFacts::from_pending(
                        true,
                        epoch_id,
                        turn_id,
                        0,
                        batch_len,
                        operation_id.clone(),
                        prior_watermark,
                        &canonical_commands,
                        None,
                    );
                    let mut resolved = Vec::with_capacity(canonical_commands.len());
                    for (idx, invocation) in canonical_commands.into_iter().enumerate() {
                        let batch_index = u32::try_from(idx).unwrap_or(u32::MAX);
                        let mut facts = base_facts.clone();
                        facts.batch_index = batch_index;
                        let directive = binding
                            .execute_slash(
                                &self.state,
                                SlashRequest {
                                    name: invocation.command.clone(),
                                    raw_args: invocation.raw_args.clone(),
                                    epoch_id,
                                    turn_id,
                                    session_busy: true,
                                    has_user_input: false,
                                    batch_index,
                                    batch_len,
                                },
                                Some(facts),
                                cancellation,
                            )
                            .await?;
                        if !matches!(
                            directive,
                            SlashTurnDirective::SettleDirect {
                                visibility: crate::TurnContextVisibility::Ephemeral,
                                ..
                            }
                        ) {
                            return Err(Error::config(
                                "allow_while_busy slash command must return direct ephemeral output",
                            ));
                        }
                        let is_rejected = matches!(
                            directive,
                            SlashTurnDirective::SettleDirect { rejected: true, .. }
                        );
                        resolved.push(ResolvedSlashDirective {
                            invocation,
                            directive,
                        });
                        if is_rejected {
                            break;
                        }
                    }
                    let ComposedSlashBatch::SettleDirect {
                        invocations,
                        output,
                        control_outputs,
                        rejected,
                        ..
                    } = crate::compose_slash_batch(resolved, None)?
                    else {
                        return Err(Error::config(
                            "busy slash batch cannot continue into LLM turn",
                        ));
                    };
                    Ok(PreparedAgentSlash::Busy {
                        epoch_id,
                        turn_id,
                        invocations,
                        output,
                        control_outputs,
                        rejected,
                    })
                }
                Err(err) => Err(err),
                Ok(mut reservation) => {
                    reservation.submission_operation_id = operation_id;
                    self.ensure_model_open()?;
                    Ok(PreparedAgentSlash::IdleDeferred {
                        canonical_commands,
                        user_input,
                        reservation: Box::new(reservation),
                    })
                }
            }
        }
    }

    pub(crate) fn begin_deferred_slash_active(
        self: &Arc<Self>,
        token: CancellationToken,
        reason: Arc<Mutex<Option<crate::InterruptReason>>>,
    ) -> Result<DeferredSlashActiveGuard, Error> {
        {
            let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
            self.ensure_open()?;
            if self.replacing.load(Ordering::Acquire) {
                if !token.is_cancelled() {
                    *reason.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some(crate::InterruptReason::StateReplaced);
                }
                token.cancel();
                return Err(Error::Cancelled);
            }
            if token.is_cancelled() {
                return Err(Error::Cancelled);
            }
            *active = Some(super::commands::ActiveOperation { token, reason });
        }
        self.publish_activity();
        Ok(DeferredSlashActiveGuard {
            inner: self.clone(),
            armed: true,
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Deferred slash execution receives pre-validated batch inputs, reservation, active guard, stream channel, and cancellation"
    )]
    pub(crate) async fn execute_deferred_agent_slash(
        self: &Arc<Self>,
        canonical_commands: Vec<crate::runtime::slash::SlashInvocation>,
        user_input: Option<SessionInput>,
        resolver: Option<Arc<dyn crate::InputAdmissionResolver>>,
        #[cfg_attr(not(feature = "wasm"), allow(unused_mut))] mut reservation: OperationReservation,
        #[cfg_attr(not(feature = "wasm"), allow(unused_mut))]
        mut active_guard: DeferredSlashActiveGuard,
        events: Option<tokio::sync::mpsc::Sender<crate::ModelEvent>>,
        token: CancellationToken,
    ) -> Result<TurnOutcome, Error> {
        #[cfg(not(feature = "wasm"))]
        {
            let _ = (
                canonical_commands,
                user_input,
                resolver,
                reservation,
                active_guard,
                events,
                token,
            );
            return Err(Error::config(
                "agent slash commands require wasm feature support",
            ));
        }
        #[cfg(feature = "wasm")]
        {
            use crate::runtime::slash::{
                ComposedSlashBatch, ResolvedSlashDirective, SlashRequest, SlashTurnDirective,
            };

            let Some(binding) = self.runtime.agent_binding().cloned() else {
                return Err(Error::config(
                    "active Session has no WASM Agent installed for slash execution",
                ));
            };
            let batch_len = u32::try_from(canonical_commands.len())
                .map_err(|_| Error::config("slash batch length exceeds u32"))?;
            self.ensure_model_open()?;
            self.initialize(&token).await?;
            let snap = self.state();
            let (pending_epoch, next_epoch) = {
                let ctx = self.context.lock().unwrap_or_else(|e| e.into_inner());
                (ctx.pending_epoch(), ctx.next_model_epoch()?)
            };
            let epoch_id = if pending_epoch {
                next_epoch
            } else {
                snap.epoch_id
            };
            let preview_turn_id = if pending_epoch {
                1
            } else {
                snap.last_turn_id.checked_add(1).ok_or_else(|| {
                    crate::budget::reject(crate::LimitKind::Arithmetic, "turn counter overflow")
                })?
            };
            let (original, candidate, endpoint) = self
                .state
                .lifecycle_candidate(self.closed.clone(), self.faulted.clone());
            let has_user_input = user_input.is_some();
            let prior_watermark = if pending_epoch {
                None
            } else {
                self.admitted_inputs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .latest_direct_input_watermark
                    .clone()
            };
            let base_facts = crate::runtime::slash::SlashBatchFacts::from_pending(
                false,
                epoch_id,
                preview_turn_id,
                0,
                batch_len,
                reservation.submission_operation_id.clone(),
                prior_watermark,
                &canonical_commands,
                user_input.as_ref(),
            );
            let mut resolved = Vec::with_capacity(canonical_commands.len());
            for (idx, invocation) in canonical_commands.into_iter().enumerate() {
                let batch_index = u32::try_from(idx).unwrap_or(u32::MAX);
                let mut facts = base_facts.clone();
                facts.batch_index = batch_index;
                let directive = binding
                    .execute_slash(
                        &candidate,
                        SlashRequest {
                            name: invocation.command.clone(),
                            raw_args: invocation.raw_args.clone(),
                            epoch_id,
                            turn_id: preview_turn_id,
                            session_busy: false,
                            has_user_input,
                            batch_index,
                            batch_len,
                        },
                        Some(facts),
                        &token,
                    )
                    .await?;
                let is_rejected = matches!(
                    directive,
                    SlashTurnDirective::SettleDirect { rejected: true, .. }
                );
                resolved.push(ResolvedSlashDirective {
                    invocation,
                    directive,
                });
                if is_rejected {
                    break;
                }
            }
            drop(endpoint);
            reservation.review_commands = crate::runtime::slash::review_commands(&resolved);
            let composed = crate::compose_slash_batch(resolved, user_input)?;
            let staged_control = (!matches!(
                composed,
                ComposedSlashBatch::SettleDirect { rejected: true, .. }
            ))
            .then(|| StagedSlashControl {
                original,
                candidate,
            });
            if composed.needs_model() {
                self.prepare_model_reservation(&mut reservation).await?;
            }
            // Ensure activity observers and inbox waiters are always notified if
            // the handoff fails or is cancelled before downstream installs its own guard.
            struct HandoffCleanup<'a>(&'a SessionInner);
            impl Drop for HandoffCleanup<'_> {
                fn drop(&mut self) {
                    if self
                        .0
                        .active
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .is_none()
                    {
                        self.0.publish_activity();
                        self.0.inbox.changed.notify_one();
                    }
                }
            }
            active_guard.disarm();
            let _handoff_cleanup = HandoffCleanup(self);
            match composed {
                ComposedSlashBatch::ContinueWithLlm {
                    input,
                    invocations,
                    control_outputs,
                    generated_part_count,
                } => {
                    reservation.user_target = Some(false);
                    reservation.admission_resolver = resolver;
                    reservation.staged_slash_control = staged_control;
                    reservation.pending_slash =
                        Some(crate::runtime::slash::PendingSlashSettlement {
                            invocations,
                            control_outputs,
                            generated_part_count,
                            submission_operation_id: reservation.submission_operation_id.clone(),
                        });
                    self.submit_reserved(Some(input), events, Arc::new(reservation), token)
                        .await
                }
                ComposedSlashBatch::SettleDirect {
                    invocations,
                    output,
                    control_outputs,
                    visibility,
                    rejected,
                } => {
                    self.execute_direct_slash_reserved(
                        DirectSlashSettlement {
                            invocations,
                            output,
                            control_outputs,
                            visibility,
                            rejected,
                            staged_control,
                        },
                        events,
                        Arc::new(reservation),
                        token,
                    )
                    .await
                }
            }
        }
    }

    pub(crate) async fn execute_direct_slash_reserved(
        self: &Arc<Self>,
        direct: DirectSlashSettlement,
        events: Option<tokio::sync::mpsc::Sender<crate::ModelEvent>>,
        reservation: Arc<OperationReservation>,
        token: CancellationToken,
    ) -> Result<TurnOutcome, Error> {
        use crate::runtime::slash::build_direct_slash_outcome;
        let DirectSlashSettlement {
            invocations,
            output,
            control_outputs,
            visibility,
            rejected,
            staged_control,
        } = direct;

        struct DirectSlashGuard<'a> {
            inner: &'a Arc<SessionInner>,
            ephemeral: bool,
            fault_armed: bool,
            succeeded: bool,
        }
        impl Drop for DirectSlashGuard<'_> {
            fn drop(&mut self) {
                let mut active = self.inner.active.lock().unwrap_or_else(|e| e.into_inner());
                *active = None;
                let failed = if self.fault_armed {
                    self.inner.faulted.store(true, Ordering::Release);
                    true
                } else {
                    false
                };
                let cleared_wake = {
                    let mut inbox = self
                        .inner
                        .inbox
                        .state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    let pause = failed || (!self.ephemeral && !self.succeeded);
                    inbox.end_turn(pause)
                };
                drop(active);
                if let Some(anchor) = cleared_wake.and_then(|wake| wake.span_anchor) {
                    crate::observation::lifecycle::complete_wake_delivery(
                        self.inner.auditor.as_ref(),
                        anchor,
                        self.inner.state.processes().session_id(),
                        self.inner.lifecycle_subagent_id().as_deref(),
                        None,
                        microcrab_auditor::LifecycleSpanOutcome::Cancelled,
                        Some("paused"),
                    );
                }
                self.inner.publish_activity();
                self.inner.inbox.changed.notify_one();
            }
        }

        let ephemeral = rejected || visibility == crate::TurnContextVisibility::Ephemeral;

        let cleared_unclaimed_wake = {
            let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
            self.ensure_open()?;
            if self.replacing.load(Ordering::Acquire) {
                if !token.is_cancelled() {
                    *reservation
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
            if inbox.retired || inbox.retiring {
                return Err(Error::config("Session conversation is retired or retiring"));
            }
            let cleared = if ephemeral {
                None
            } else {
                inbox.paused = false;
                inbox.model_admission_paused = false;
                inbox.clear_unclaimed_agent_wake()
            };
            inbox.begin_turn();
            *active = Some(super::commands::ActiveOperation {
                token: token.clone(),
                reason: reservation.interrupt_reason.clone(),
            });
            cleared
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
        let mut guard = DirectSlashGuard {
            inner: self,
            ephemeral,
            fault_armed: false,
            succeeded: false,
        };
        self.publish_activity();
        let _cancel = CancelOnDrop(token.clone());

        if ephemeral {
            let fence = self.endpoint.fence().await?;
            if token.is_cancelled() {
                return Err(Error::Cancelled);
            }
            // Ephemeral slash never materializes a pending epoch or mutates Context;
            // settle under the live epoch while advancing last_turn_id for completion ordering.
            let live_snap = self.state.snapshot();
            let turn_id = live_snap.last_turn_id.checked_add(1).ok_or_else(|| {
                crate::budget::reject(crate::LimitKind::Arithmetic, "turn counter overflow")
            })?;
            let epoch_id = live_snap.epoch_id;

            let context = self
                .context
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let continuation = self
                .navigation
                .continuation
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();

            if token.is_cancelled() {
                return Err(Error::Cancelled);
            }
            if let Some(staged) = &staged_control {
                self.state
                    .commit_control_state(&staged.original, &staged.candidate)?;
            }
            guard.fault_armed = true;
            self.state.update(|state| {
                state.last_turn_id = turn_id;
            });
            drop(fence);
            if let Some(cont) = continuation {
                self.persist(&context, Some(cont)).await?;
            } else {
                self.persist_inter_turn(&context, true).await?;
            }
            guard.fault_armed = false;

            if let Some(tx) = &events {
                if !output.is_empty() {
                    let _ = tx
                        .send(crate::ModelEvent::TextDelta {
                            text: output.clone(),
                        })
                        .await;
                }
                let _ = tx
                    .send(crate::ModelEvent::Finished {
                        usage: microcrab_protocol::Usage::default(),
                    })
                    .await;
            }
            let outcome = build_direct_slash_outcome(
                epoch_id,
                turn_id,
                invocations,
                output,
                control_outputs,
                crate::TurnContextVisibility::Ephemeral,
                rejected,
            );
            self.publish_completed_at(epoch_id, turn_id, &outcome, false)?;
            guard.succeeded = true;
            return Ok(outcome);
        }

        // Recorded non-rejected direct slash: commit deterministic User + Assistant pair with 0 LLM calls.
        if self.has_continuation() && !self.retry_ready() {
            return Err(Error::config(
                "resume or recover before submitting a recorded slash turn",
            ));
        }
        let superseded = (self.has_lifecycle_subscriber(LifecycleEventKind::OnTurnEnded)
            && self.retry_ready())
        .then(|| {
            let previous = self.state();
            TurnEndedEvent {
                epoch_id: previous.epoch_id,
                turn_id: previous.turn_id.unwrap_or(previous.last_turn_id),
                outcome: TurnSettlement::Cancelled,
            }
        });
        self.initialize(&token).await?;
        let mut context = self
            .context
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let entered_epoch = context.pending_epoch();
        if entered_epoch && self.has_continuation() {
            return Err(Error::config(
                "resolve the prepared retry before changing epoch",
            ));
        }
        if entered_epoch {
            guard.fault_armed = true;
            self.boundary(Boundary::EpochEnded, &token).await?;
            context.materialize_epoch()?;
            let _fence = self.endpoint.fence().await?;
            self.commit_epoch_entry_fenced(
                &context,
                self.state.recovery_snapshot(),
                None,
                self.state.agent_metadata(),
            )
            .await?;
            self.state
                .update(|state| state.enter_epoch(context.epoch()));
            self.admitted_inputs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .reset_for_epoch(context.epoch());
            *self.context.lock().unwrap_or_else(|e| e.into_inner()) = context.clone();
            self.sync_context_usage(&context)?;
            self.boundary(Boundary::EpochStarted, &token).await?;
            guard.fault_armed = false;
        }
        let initial_required = *self
            .navigation
            .epoch
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            != Some(context.epoch());
        if initial_required {
            self.persist_initial(&context).await?;
        }

        let recorded_entries: Vec<&crate::runtime::slash::SlashControlOutput> = control_outputs
            .iter()
            .filter(|entry| entry.visibility == crate::TurnContextVisibility::Recorded)
            .collect();
        let user_text = recorded_entries
            .iter()
            .map(|entry| {
                if entry.raw_args.trim().is_empty() {
                    format!("/{}", entry.command)
                } else {
                    format!("/{} {}", entry.command, entry.raw_args.trim())
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        let recorded_output = recorded_entries
            .iter()
            .filter(|entry| !entry.output.is_empty())
            .map(|entry| entry.output.as_str())
            .collect::<Vec<_>>()
            .join("\n\n");

        let mut fence = self.endpoint.fence().await?;
        if token.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let mut prepared_candidate = None;
        for _ in 0..2 {
            let original = self.state.preview();
            let original_snap = original.snapshot();
            if let Some(staged) = &staged_control {
                original.validate_control_witness(&staged.original, entered_epoch)?;
            }
            let preview = original.preview();
            if let Some(staged) = &staged_control {
                preview.apply_staged_control(&staged.candidate);
            }
            let turn_id = original_snap.last_turn_id.checked_add(1).ok_or_else(|| {
                crate::budget::reject(crate::LimitKind::Arithmetic, "turn counter overflow")
            })?;
            preview.update(|state| {
                state.turn_id = Some(turn_id);
                state.round_id = None;
                state.last_turn_id = turn_id;
                state.consecutive_agent_wakes = 0;
                state.dialogue_turn = None;
                state.dialogue_turn_live = false;
            });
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
            let model_vars = preview.model_variables()?;
            let mut candidate = context.clone();
            let mut canonical_user = SessionInput::text(user_text.clone());
            crate::runtime::vault_projection::normalize_inbound_session_input(
                &preview,
                &mut canonical_user,
            );
            candidate.admit_user(canonical_user, &model_vars)?;
            candidate.append_response(&microcrab_protocol::Response {
                provider_metadata: None,
                content: recorded_output.clone(),
                tool_calls: Vec::new(),
                usage: microcrab_protocol::Usage::default(),
            })?;
            let end_preview = preview.preview();
            end_preview.refresh_preview(Boundary::TurnEnded)?;
            if self.state.live_dialogue_turn().is_some() {
                drop(fence);
                if let Err(error) = self
                    .settle_live_external_dialogues(DialogueTerminalReason::Interrupted)
                    .await
                {
                    guard.fault_armed = true;
                    return Err(error);
                }
                fence = self.endpoint.fence().await?;
                if token.is_cancelled() {
                    return Err(Error::Cancelled);
                }
                continue;
            }
            prepared_candidate = Some((original, preview, turn_id, candidate));
            break;
        }
        let (original, preview, turn_id, candidate) =
            prepared_candidate.ok_or(Error::StateObservationConflict)?;
        if token.is_cancelled() {
            return Err(Error::Cancelled);
        }
        if !self.state.commit_input(&original, &preview) {
            return Err(Error::StateObservationConflict);
        }

        guard.fault_armed = true;
        self.model_retry_ready.store(false, Ordering::Release);
        self.navigation
            .continuation
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        *self
            .active_pending_slash
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        self.turn_tool_calls_executed.store(0, Ordering::Release);
        self.refresh_turn_ended_projection();
        let epoch_id = candidate.epoch();
        let baseline_generation = candidate.baseline_generation();
        *self
            .turn_context_cursor
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = (epoch_id, candidate.admitted_items().1.len());
        self.admitted_inputs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_direct_slash_recorded(
                epoch_id,
                baseline_generation,
                turn_id,
                &invocations,
                candidate.admitted_items().1,
            );
        *self.context.lock().unwrap_or_else(|e| e.into_inner()) = candidate.clone();
        self.sync_context_usage(&candidate)?;
        drop(fence);
        self.persist_inter_turn(&candidate, true).await?;
        self.state.update(|state| {
            state.turn_id = None;
            state.round_id = None;
        });
        guard.fault_armed = false;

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
        if let Some(tx) = &events {
            if !output.is_empty() {
                let _ = tx
                    .send(crate::ModelEvent::TextDelta {
                        text: output.clone(),
                    })
                    .await;
            }
            let _ = tx
                .send(crate::ModelEvent::Finished {
                    usage: microcrab_protocol::Usage::default(),
                })
                .await;
        }
        let outcome = build_direct_slash_outcome(
            epoch_id,
            turn_id,
            invocations,
            output,
            control_outputs,
            crate::TurnContextVisibility::Recorded,
            false,
        );
        self.publish_completed_at(epoch_id, turn_id, &outcome, false)?;
        guard.succeeded = true;
        Ok(outcome)
    }
}
