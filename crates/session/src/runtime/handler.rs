//! Admitted-turn execution over live State. Permission gates every tool dispatch.
use super::journal::RoundContinuation;
use super::tool::{
    DialogueReplyOwner, DialogueReplyRegistration, ToolContext, ToolRegistration, ToolRegistry,
};
pub(crate) mod permissions;
use crate::ModelEvent;
use crate::boundary::Boundary;
use crate::context::Context;
use crate::policy::SessionPermission;
use crate::utils::cancel::CancelOnDrop;
use crate::{Client, Error, SessionState, State};
use microcrab_auditor::Auditor;
use microcrab_auditor::{
    AuditBody, AuditorError, BoxFuture, HookContext, HookPayload, Injection, Moment,
};
use microcrab_protocol::{Response, ToolDefinition, Usage};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// One main call owns this witness across all transport retries. Publication and
/// intervention still delegate even when audit publication is disabled.
struct UsageRequestAuditor<'a> {
    inner: &'a dyn Auditor,
    state: &'a State,
    rewritten: std::sync::atomic::AtomicBool,
}
impl Auditor for UsageRequestAuditor<'_> {
    fn is_enabled(&self) -> bool {
        self.inner.is_enabled()
    }
    fn publish(&self, moment: Moment, body: AuditBody) {
        self.inner.publish(moment, body);
    }
    fn intervene<'a>(
        &'a self,
        moment: Moment,
        context: HookContext<'a>,
    ) -> BoxFuture<'a, Result<Injection, AuditorError>> {
        Box::pin(async move {
            let mut injection = self.inner.intervene(moment, context).await?;
            if let Some(body) = injection.request_body.as_mut() {
                if moment == Moment::RequestPrepared {
                    super::vault_projection::project_outbound_request_body(self.state, body);
                }
                self.rewritten
                    .store(true, std::sync::atomic::Ordering::Release);
            }
            Ok(injection)
        })
    }
    fn flush(&self) -> BoxFuture<'_, Result<(), AuditorError>> {
        self.inner.flush()
    }
    fn observes_lifecycle(&self) -> bool {
        self.inner.observes_lifecycle()
    }
    fn publish_lifecycle(&self, span: microcrab_auditor::LifecycleSpan) {
        self.inner.publish_lifecycle(span);
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnStopReason {
    #[default]
    ModelCompleted,
    RoundLimit,
    RepeatedInvalidToolArguments,
    DirectSlash,
    DirectSlashRejected,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TurnOutcome {
    pub content: String,
    pub rounds: usize,
    pub usage: Usage,
    #[serde(default)]
    pub stop_reason: TurnStopReason,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slash: Option<crate::runtime::slash::SlashTurnSettlement>,
}

/// Executes admitted work; Session owns admission and the bound auditor port.
pub trait RuntimeHandler: Send + Sync {
    fn execute_turn(
        &self,
        state: &SessionState,
        context: &mut Context,
        client: &dyn Client,
        auditor: &dyn Auditor,
        cancellation: CancellationToken,
    ) -> impl std::future::Future<Output = Result<TurnOutcome, Error>> + Send;
}

pub struct Runtime {
    tools: Arc<std::sync::RwLock<permissions::AppliedCatalog>>,
    #[cfg(feature = "wasm")]
    provisioned_wasm: Vec<Arc<dyn super::tool::Tool>>,
    #[cfg(feature = "wasm")]
    agent_binding: Option<super::wasm::AgentLifecycle>,
    controls:
        std::sync::RwLock<Option<std::sync::Weak<dyn super::tool::switch_mode::SessionControl>>>,
    reply_owner: std::sync::OnceLock<std::sync::Weak<dyn DialogueReplyOwner>>,
    permission: Arc<crate::policy::PermissionController>,
    delegate: Option<Arc<dyn super::tool::delegate::DelegateExecutor>>,
}

impl Runtime {
    pub fn new(
        tools: Vec<ToolRegistration>,
        permission: Arc<dyn SessionPermission>,
    ) -> Result<Self, Error> {
        #[cfg(feature = "wasm")]
        let provisioned_wasm: Vec<Arc<dyn super::tool::Tool>> = tools
            .iter()
            .filter_map(|registration| match registration {
                ToolRegistration::Wasm(tool) => Some(tool.clone()),
                _ => None,
            })
            .collect();
        let tools = ToolRegistry::new(tools)?;
        let initial_overrides = permission.initial_overrides();
        let controller = Arc::new(crate::policy::PermissionController::new(permission));
        controller
            .configure_tools(tools.origins(), tools.provider_defaults()?)
            .map_err(|error| {
                Error::config_with_private(error.public_reason(), error.to_string())
            })?;
        if !initial_overrides.is_empty() {
            let snapshot = controller.snapshot().map_err(|error| {
                Error::config_with_private(error.public_reason(), error.to_string())
            })?;
            let mut config = snapshot.config;
            config.overrides = initial_overrides;
            controller
                .replace_user(snapshot.revision, config)
                .map_err(|error| {
                    Error::config_with_private(error.public_reason(), error.to_string())
                })?;
        }
        Ok(Self {
            tools: Arc::new(std::sync::RwLock::new(permissions::AppliedCatalog::new(
                tools,
            ))),
            #[cfg(feature = "wasm")]
            provisioned_wasm,
            #[cfg(feature = "wasm")]
            agent_binding: None,
            controls: std::sync::RwLock::new(None),
            reply_owner: std::sync::OnceLock::new(),
            permission: controller,
            delegate: None,
        })
    }
    /// Bind the loaded Guest independently of the current tool projection.
    #[cfg(feature = "wasm")]
    pub fn with_agent_binding(
        mut self,
        binding: super::wasm::AgentLifecycle,
    ) -> Result<Self, Error> {
        if self.agent_binding.is_some() {
            return Err(Error::config("Runtime already has an Agent binding"));
        }
        if self.provisioned_wasm.iter().any(|tool| {
            tool.wasm_lifecycle()
                .is_none_or(|owner| owner.identity() != binding.identity())
        }) {
            return Err(Error::config(
                "WASM tool does not belong to the bound Agent instance",
            ));
        }
        self.agent_binding = Some(binding);
        Ok(self)
    }

    /// Admit a direct invocation already reserved in this State's execution owner.
    /// Callers must pass the same original arguments to the registered tool; WASM
    /// validates these against the proof before entering the component.
    pub async fn admit_invocation(
        &self,
        call: &microcrab_protocol::ToolCall,
        invocation: &mut ToolContext,
        issuer: &crate::context::Content,
    ) -> Result<(), crate::policy::PermissionError> {
        use crate::policy::{PermissionError, PermissionRequest};
        let registry = self.registry();
        registry
            .validate(call)
            .map_err(|e| PermissionError::InvalidConfiguration(e.to_string()))?;
        if registry.origin(&call.name) == Some(super::tool::ToolOrigin::Builtin) {
            if call.name == "job" {
                crate::runtime::execution::job::validate(&call.arguments)
                    .and_then(|_| {
                        crate::runtime::execution::job::bind_redirect_destination(
                            &call.arguments,
                            invocation,
                        )
                    })
                    .map_err(|e| PermissionError::InvalidConfiguration(e.to_string()))?;
                if let Some(action) = call
                    .arguments
                    .get("action")
                    .and_then(serde_json::Value::as_str)
                    && crate::runtime::execution::job::canonical(action)
                        .is_some_and(|canonical| canonical != action)
                {
                    return Err(PermissionError::InvalidConfiguration("direct job admission requires the canonical action; normalize the action before admission and execution".into()));
                }
            } else if call.name == "delegate"
                && call
                    .arguments
                    .get("action")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("start")
                    == "start"
            {
                let target = call
                    .arguments
                    .get("target")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let mode = call
                    .arguments
                    .get("mode")
                    .and_then(serde_json::Value::as_str);
                let (canonical_target, canonical_mode) = invocation
                    .state
                    .resolve_delegate(target, mode)
                    .map_err(|e| PermissionError::InvalidConfiguration(e.to_string()))?;
                if target != canonical_target || mode != Some(canonical_mode.as_str()) {
                    return Err(PermissionError::InvalidConfiguration(format!(
                        "direct delegate admission requires canonical target {canonical_target:?} and explicit mode {canonical_mode:?} before admission and execution"
                    )));
                }
            }
        }
        let id = invocation.execution_id.ok_or_else(|| {
            PermissionError::InvalidConfiguration(
                "direct admission requires a reserved execution identity".into(),
            )
        })?;
        let row = invocation
            .state
            .executions()
            .get(id)
            .map_err(|e| PermissionError::InvalidConfiguration(e.to_string()))?;
        if invocation.call_id != call.id
            || invocation.tool != call.name
            || !invocation.subject.is_tool()
            || row.session_id != invocation.session_id
            || row.call_id != invocation.call_id
            || row.agent != invocation.agent
            || row.mode != invocation.mode
            || row.tool != invocation.tool
            || row.subject != invocation.subject
            || !row.status.is_pending()
        {
            return Err(PermissionError::InvalidConfiguration(
                "direct admission execution identity mismatch".into(),
            ));
        }
        let snapshot = self.permission.snapshot()?;
        invocation.tool_description = registry.tool_description(&call.name).map(str::to_owned);
        let request = PermissionRequest {
            subject: invocation.subject.clone(),
            session_id: invocation.session_id.clone(),
            call_id: call.id.clone(),
            tool: call.name.clone(),
            arguments: call.arguments.clone(),
            agent: snapshot.config.agent.clone(),
            mode: snapshot.config.mode.clone(),
            revision: snapshot.revision,
            confirmation: None,
        };
        let proof = self
            .permission
            .admit(
                &request,
                invocation,
                issuer,
                registry.admission_identity(&call.name),
            )
            .await?;
        if !Arc::ptr_eq(&registry, &self.registry()) {
            return Err(PermissionError::StalePolicy);
        }
        invocation.admission = Some(proof);
        Ok(())
    }
    /// Admit a direct lifecycle attempt for an exact registered component. The
    /// embedder retains responsibility for acknowledged intent and settlement.
    #[cfg(feature = "wasm")]
    pub fn admit_initialization(
        &self,
        lifecycle: &super::wasm::AgentLifecycle,
        invocation: &mut ToolContext,
    ) -> Result<(), crate::policy::PermissionError> {
        use crate::policy::{InvocationSubject, PermissionError};
        let InvocationSubject::AgentInit {
            generation,
            attempt,
            ..
        } = &invocation.subject
        else {
            return Err(PermissionError::InvalidConfiguration(
                "initialization requires an AgentInit subject".into(),
            ));
        };
        if *attempt == 0
            || *generation
                != lifecycle
                    .generation(&invocation.state)
                    .map_err(|error| PermissionError::InvalidConfiguration(error.to_string()))?
        {
            return Err(PermissionError::InvalidConfiguration(
                "initialization generation or attempt does not match registered lifecycle".into(),
            ));
        }
        self.admit_lifecycle(lifecycle, invocation)
    }

    /// Admit a lifecycle hook invocation for an exact registered WASM component.
    #[cfg(feature = "wasm")]
    pub(crate) fn admit_lifecycle(
        &self,
        lifecycle: &super::wasm::AgentLifecycle,
        invocation: &mut ToolContext,
    ) -> Result<(), crate::policy::PermissionError> {
        use crate::policy::PermissionError;
        let registered = self
            .agent_binding()
            .filter(|candidate| candidate.identity() == lifecycle.identity())
            .ok_or_else(|| {
                PermissionError::InvalidConfiguration(
                    "lifecycle component is not registered in this Runtime".into(),
                )
            })?;
        self.admit_guest_execution(
            registered.component(),
            registered.admission_identity(),
            invocation,
        )
    }

    #[cfg(feature = "wasm")]
    pub(in crate::runtime) fn admit_guest_execution(
        &self,
        digest: &str,
        admission_identity: &str,
        invocation: &mut ToolContext,
    ) -> Result<(), crate::policy::PermissionError> {
        use crate::policy::{InvocationSubject, PermissionError};
        let registry = self.registry();
        let (InvocationSubject::AgentLifecycle { component, .. }
        | InvocationSubject::AgentInit { component, .. }) = &invocation.subject
        else {
            return Err(PermissionError::InvalidConfiguration(
                "lifecycle admission requires a registered non-tool subject".into(),
            ));
        };
        if component != digest || !invocation.tool.is_empty() {
            return Err(PermissionError::InvalidConfiguration(
                "lifecycle component does not match registered lifecycle".into(),
            ));
        }
        let id = invocation.execution_id.ok_or_else(|| {
            PermissionError::InvalidConfiguration(
                "lifecycle admission requires a reserved execution identity".into(),
            )
        })?;
        let row = invocation
            .state
            .executions()
            .get(id)
            .map_err(|e| PermissionError::InvalidConfiguration(e.to_string()))?;
        if row.session_id != invocation.session_id
            || row.call_id != invocation.call_id
            || row.agent != invocation.agent
            || row.mode != invocation.mode
            || row.subject != invocation.subject
            || !row.tool.is_empty()
            || !row.status.is_pending()
        {
            return Err(PermissionError::InvalidConfiguration(
                "lifecycle admission execution identity mismatch".into(),
            ));
        }
        let proof = self
            .permission
            .admit_lifecycle(invocation, admission_identity.into())?;
        if !Arc::ptr_eq(&registry, &self.registry()) {
            return Err(PermissionError::StalePolicy);
        }
        invocation.admission = Some(proof);
        Ok(())
    }
    /// Replace only editable user policy; native/catalog defaults and current
    /// agent/mode retain the controller's existing read-only validation.
    pub fn replace_permissions(
        &self,
        expected_revision: u64,
        config: crate::policy::PermissionConfig,
    ) -> Result<crate::policy::PolicySnapshot, crate::policy::PermissionError> {
        self.permission.replace_user(expected_revision, config)
    }
    pub fn permission_controller(&self) -> Arc<crate::policy::PermissionController> {
        self.permission.clone()
    }
    pub(crate) fn bind_delegate_parent(
        &self,
        parent: std::sync::Weak<dyn super::tool::delegate::DelegateParent>,
    ) {
        if let Some(delegate) = &self.delegate {
            delegate.bind_parent(parent);
        }
    }
    pub fn with_delegate_executor(
        mut self,
        executor: Arc<dyn super::tool::delegate::DelegateExecutor>,
    ) -> Self {
        self.delegate = Some(executor);
        self
    }
    pub(crate) fn bind_controls(
        &self,
        control: std::sync::Weak<dyn super::tool::switch_mode::SessionControl>,
    ) {
        *self.controls.write().unwrap_or_else(|e| e.into_inner()) = Some(control);
    }
    pub(crate) fn delegate_executor(
        &self,
    ) -> Option<Arc<dyn super::tool::delegate::DelegateExecutor>> {
        self.delegate.clone()
    }
    pub(crate) fn bind_dialogue_reply_owner(&self, owner: std::sync::Weak<dyn DialogueReplyOwner>) {
        // Runtime is moved into a single Session; there is no public rebinding path.
        let _ = self.reply_owner.set(owner);
    }
    pub(crate) fn dialogue_reply_is_registered(&self, name: &str, identity: &str) -> bool {
        self.registry().dialogue_reply_is_registered(name, identity)
    }
    fn controls(&self) -> Option<Arc<dyn super::tool::switch_mode::SessionControl>> {
        self.controls
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(std::sync::Weak::upgrade)
    }
    pub(crate) fn registry(&self) -> Arc<ToolRegistry> {
        self.tools
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .registry
            .clone()
    }
    /// Initial Session assembly only; never changes an already frozen epoch.
    pub(crate) fn configure_conversation_tools(
        &self,
        identity: Option<&crate::state::communication::ConversationIdentity>,
        interactive_root: bool,
    ) -> Result<(), Error> {
        let registry = Arc::new(
            self.registry()
                .for_conversation(identity, interactive_root)?,
        );
        let provider = registry.provider_defaults()?;
        let snapshot = self
            .permission
            .tool_config(&registry.origins(), &provider, &[])
            .map_err(|error| {
                Error::config_with_private(error.public_reason(), error.to_string())
            })?;
        self.publish_catalog(registry, provider, snapshot)
            .map_err(|error| {
                Error::config_with_private(error.public_reason(), error.to_string())
            })?;
        Ok(())
    }
    pub(crate) fn prepare_external_tools(
        &self,
        tools: Vec<Arc<dyn super::tool::Tool>>,
    ) -> Result<Arc<ToolRegistry>, Error> {
        Ok(Arc::new(self.registry().replacing_external(tools)?))
    }
    pub(crate) fn prepare_model_catalog(
        &self,
        owner: &dyn crate::ModelAdmission,
        effect: Option<&DialogueReplyRegistration>,
        external: Option<Vec<Arc<dyn super::tool::Tool>>>,
    ) -> Result<Arc<ToolRegistry>, Error> {
        let current = self.registry();
        let registry = current.replacing_dialogue_reply(owner, effect)?;
        let registry = match external {
            Some(external) => registry.replacing_external(external)?,
            None => registry,
        };
        registry.validate_model_owner(owner)?;
        Ok(Arc::new(registry))
    }

    pub(crate) fn delegate_available(&self) -> bool {
        self.delegate.is_some() && self.origin("delegate").is_some()
    }
    #[cfg(feature = "wasm")]
    pub(crate) fn agent_binding(&self) -> Option<&super::wasm::AgentLifecycle> {
        self.agent_binding.as_ref()
    }
    /// An embedder can register a strict subset of a Guest's tools. Only a
    /// complete registration follows newly available environment tools.
    #[cfg(feature = "wasm")]
    pub(crate) fn retain_provisioned_tools(&self, tools: &mut Vec<Arc<dyn super::tool::Tool>>) {
        let Some(binding) = &self.agent_binding else {
            return;
        };
        let original = binding
            .agents()
            .iter()
            .map(|agent| agent.tools.len())
            .sum::<usize>();
        if self.provisioned_wasm.len() < original {
            let names = self
                .provisioned_wasm
                .iter()
                .map(|tool| tool.definition().name)
                .collect::<std::collections::HashSet<_>>();
            tools.retain(|tool| names.contains(&tool.definition().name));
        }
    }
    #[cfg(feature = "wasm")]
    pub(crate) fn resolve_agent_binding(
        &self,
        selected: Option<crate::AgentInfo>,
    ) -> Result<Option<crate::AgentInfo>, Error> {
        if let Some(binding) = &self.agent_binding {
            match (selected.as_ref(), binding.agents()) {
                (Some(info), agents) if !agents.contains(info) => {
                    return Err(Error::config(
                        "Session Agent metadata differs from the loaded component",
                    ));
                }
                (None, [only]) => return Ok(Some(only.clone())),
                (None, _) => {
                    return Err(Error::config("Select one Agent from the loaded component"));
                }
                _ => {}
            }
        } else if self
            .provisioned_wasm
            .iter()
            .any(|tool| tool.wasm_lifecycle().is_some())
        {
            return Err(Error::config(
                "WASM Agent tools require an explicit Runtime Agent binding",
            ));
        }
        Ok(selected)
    }
    pub fn definitions(&self) -> Vec<ToolDefinition> {
        self.registry().definitions()
    }
    pub fn origin(&self, name: &str) -> Option<super::tool::ToolOrigin> {
        self.registry().origin(name)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Turn execution borrows distinct Context, model, audit and recording owners with separate lifetimes"
    )]
    pub(crate) async fn execute_live<R: RoundRecorder>(
        &self,
        state: &State,
        context: &mut Context,
        client: &dyn Client,
        auditor: &dyn Auditor,
        cancellation: CancellationToken,
        recorder: &R,
        continuation: Option<RoundContinuation>,
        events: Option<mpsc::Sender<ModelEvent>>,
    ) -> Result<TurnOutcome, Error> {
        let limits = state.snapshot().limits;
        limits.validate()?;
        super::execution::job::require_current_definition(context.frozen_tools())?;
        let turn = cancellation.child_token();
        let _cancel = CancelOnDrop(turn.clone());
        state.refresh_writable_references(turn.clone()).await?;
        self.run_turn(
            state,
            context,
            client,
            auditor,
            turn,
            recorder,
            continuation,
            events,
        )
        .await
    }

    /// Build one consumption-checkpoint question. No content, path or secret is
    /// carried; the numbers are the facts the caller already measured.
    fn confirmation_request(
        &self,
        state: &State,
        kind: crate::budget::ConfirmationKind,
        used: usize,
        block: usize,
    ) -> Result<crate::budget::RoundLimitRequest, Error> {
        let snapshot = state.snapshot();
        Ok(crate::budget::RoundLimitRequest {
            session_id: state.processes().session_id().into(),
            epoch: snapshot.epoch_id,
            turn_id: snapshot
                .turn_id
                .ok_or_else(|| Error::config("budget confirmation requires an active turn"))?,
            kind,
            used,
            block,
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "The turn loop forwards independently borrowed Context, model, audit, recorder and cancellation owners"
    )]
    async fn run_turn<R: RoundRecorder>(
        &self,
        state: &State,
        context: &mut Context,
        client: &dyn Client,
        auditor: &dyn Auditor,
        cancellation: CancellationToken,
        recorder: &R,
        continuation: Option<RoundContinuation>,
        events: Option<mpsc::Sender<ModelEvent>>,
    ) -> Result<TurnOutcome, Error> {
        recorder.set_model_retry_ready(false);
        let limits = state.snapshot().limits;
        let mut next_output_tokens = None;
        if let Some(settled) = continuation
            .as_ref()
            .filter(|value| !value.request_prepared && !value.state_observation_pending)
        {
            let output_tokens = recorder
                .resolve_output_tokens(limits.max_output_tokens)
                .await?;
            recorder
                .compact_boundary(
                    context,
                    Some(settled.clone()),
                    false,
                    output_tokens,
                    &cancellation,
                )
                .await?;
            next_output_tokens = Some(output_tokens);
        }
        let mut prepared = continuation
            .as_ref()
            .is_some_and(|value| value.request_prepared);
        let (mut round, mut unattended, mut usage) = continuation
            .map(|value| (value.next_round, value.unattended_rounds, value.usage))
            .unwrap_or((1, 0, Usage::default()));
        let mut sending = true;
        let mut last_content = String::new();
        loop {
            if cancellation.is_cancelled() {
                if prepared {
                    recorder
                        .record(
                            context,
                            Some(recorder.build_continuation(
                                round,
                                unattended,
                                usage.clone(),
                                true,
                                false,
                            )),
                        )
                        .await?;
                    recorder.set_model_retry_ready(true);
                }
                return Err(Error::Cancelled);
            }
            // Drain any background `_into` captures that completed or streamed between rounds
            // before `<state>` projection, hooks, and variable expansion run.
            super::tool::capture::flush_captures(state, &state.executions(), None, &cancellation)
                .await?;
            let allowed = unattended.checked_add(1).is_some_and(|required| {
                crate::budget::check(crate::LimitKind::Rounds, required, limits.max_rounds).is_ok()
            });
            let prepared_request = std::mem::take(&mut prepared);
            let admission = if prepared_request {
                StepAdmission {
                    user: false,
                    send: true,
                    blocked: false,
                }
            } else {
                match recorder
                    .admit_step(
                        state,
                        context,
                        allowed,
                        sending,
                        round,
                        auditor,
                        &cancellation,
                    )
                    .await
                {
                    Ok(admission) => admission,
                    Err(Error::StateObservationConflict) => {
                        // Preserve the exact admitted suffix boundary. Unlike a
                        // prepared provider retry, this request still needs fresh
                        // State materialization after the update settles.
                        recorder
                            .record(
                                context,
                                Some(recorder.build_continuation(
                                    round,
                                    unattended,
                                    usage.clone(),
                                    false,
                                    true,
                                )),
                            )
                            .await?;
                        recorder.set_model_retry_ready(true);
                        return Err(Error::StateObservationConflict);
                    }
                    Err(error) => return Err(error),
                }
            };
            if admission.user {
                unattended = 0;
            }
            let mut stop_reason = TurnStopReason::ModelCompleted;
            let exhaustion = recorder.round_exhaustion();
            if admission.blocked && !matches!(&exhaustion, crate::budget::Exhaustion::Stop) {
                // Persist the settled boundary, never a human answer or live request.
                // Recovery must ask again before sending another automatic request.
                recorder
                    .record(
                        context,
                        Some(recorder.build_continuation(
                            round,
                            unattended,
                            usage.clone(),
                            false,
                            false,
                        )),
                    )
                    .await?;
                let request = self.confirmation_request(
                    state,
                    crate::budget::ConfirmationKind::Rounds,
                    round - 1,
                    limits.max_rounds,
                )?;
                let decision = exhaustion.resolve(request, cancellation.clone()).await?;
                if cancellation.is_cancelled() {
                    return Err(Error::Cancelled);
                }
                if decision == crate::budget::RoundLimitDecision::Continue {
                    unattended = 0;
                    // Admit arrivals during the wait at this same, not-yet-started round.
                    continue;
                }
            }
            if admission.blocked {
                recorder.stop_at_round_limit();
                stop_reason = TurnStopReason::RoundLimit;
            }
            if !admission.send {
                recorder.record(context, None).await?;
                return Ok(TurnOutcome {
                    content: last_content,
                    rounds: round - 1,
                    usage,
                    stop_reason,
                    slash: None,
                });
            }
            unattended = unattended.checked_add(1).ok_or_else(|| {
                crate::budget::reject(
                    crate::LimitKind::Arithmetic,
                    "unattended round counter overflow",
                )
            })?;
            recorder.observe_context(context)?;
            let (epoch, items) = context.admitted_items();
            client.observe_admitted(epoch, items, None).await;
            let output_tokens = match next_output_tokens.take() {
                Some(limit) => limit,
                None => {
                    recorder
                        .resolve_output_tokens(limits.max_output_tokens)
                        .await?
                }
            };
            let mut content = context.content(output_tokens)?;
            content.turn_id = state.snapshot().turn_id;
            content.round = Some(round as u64);
            #[cfg(feature = "wasm")]
            let (
                round_hook_binding,
                round_agent_name,
                round_agent_mode,
                before_subscribed,
                after_subscribed,
            ) = if let Some(binding) = self.agent_binding() {
                let snap = self.permission.snapshot().map_err(|error| {
                    Error::config_with_private(error.public_reason(), error.to_string())
                })?;
                let agent_name = snap.config.agent;
                let mode = (!snap.config.mode.is_empty()).then_some(snap.config.mode);
                let before = binding.subscribes_to_round(
                    &agent_name,
                    microcrab_agent_types::RoundEdge::BeforeRound,
                );
                let after = binding
                    .subscribes_to_round(&agent_name, microcrab_agent_types::RoundEdge::AfterRound);
                (Some(binding.clone()), agent_name, mode, before, after)
            } else {
                (None, String::new(), None, false, false)
            };
            #[cfg(feature = "wasm")]
            let mut staged_vars = (before_subscribed || after_subscribed).then(|| {
                Arc::new(std::sync::Mutex::new(
                    super::round_snapshot::StagedRoundVars::new(state),
                ))
            });
            #[cfg(feature = "wasm")]
            if before_subscribed
                && let (Some(binding), Some(staged)) =
                    (round_hook_binding.as_ref(), staged_vars.as_ref())
            {
                match self
                    .run_before_round(
                        state,
                        binding,
                        &round_agent_name,
                        round_agent_mode.clone(),
                        round as u64,
                        &content,
                        &limits,
                        Arc::clone(staged),
                        auditor,
                        &cancellation,
                    )
                    .await
                {
                    Ok(Some(patched)) => content = patched,
                    Ok(None) => {}
                    Err(error) => {
                        recorder
                            .record(
                                context,
                                Some(recorder.build_continuation(
                                    round,
                                    unattended - 1,
                                    usage.clone(),
                                    true,
                                    false,
                                )),
                            )
                            .await?;
                        recorder.set_model_retry_ready(true);
                        return Err(error);
                    }
                }
            }
            super::vault_projection::project_outbound_content(state, &mut content);
            let usage_request = context.capture_usage_request(recorder.request_route(&content)?)?;
            let usage_auditor = UsageRequestAuditor {
                inner: auditor,
                state,
                rewritten: std::sync::atomic::AtomicBool::new(false),
            };
            // Transport owns the renewable inactivity window. Session imposes no
            // elapsed-turn ceiling, but caller cancellation must interrupt a model
            // wait even when an embedding Client does not observe its token.
            // Only this model wait and pure response validation certify no admitted batch.
            const MAX_DOOM_RETRIES: u8 = 2;
            let mut doom_retry_count: u8 = 0;
            #[cfg_attr(not(feature = "wasm"), allow(unused_mut))]
            let (mut response, attempt) = loop {
                #[cfg(feature = "wasm")]
                let staged_view =
                    super::round_snapshot::StagedVariableView::new(state, staged_vars.as_ref());
                #[cfg(feature = "wasm")]
                let attempt_vars: &dyn microcrab_auditor::VariableView = &staged_view;
                #[cfg(not(feature = "wasm"))]
                let attempt_vars: &dyn microcrab_auditor::VariableView = state;
                #[cfg(feature = "wasm")]
                let attempt_events = if after_subscribed {
                    None
                } else {
                    events.clone()
                };
                #[cfg(not(feature = "wasm"))]
                let attempt_events = events.clone();
                let mut attempt_guard = crate::observation::lifecycle::LifecycleSpanGuard::start(
                    auditor,
                    microcrab_auditor::LifecycleSpanKind::RoundAttempt,
                    || {
                        let snap = state.snapshot();
                        crate::observation::lifecycle::SpanMeta {
                            cause: (doom_retry_count > 0).then(|| microcrab_auditor::SpanCause {
                                kind: microcrab_auditor::SpanCauseKind::Retry,
                                parent_span_id: None,
                                detail: Some("resample".into()),
                            }),
                            session_id: Some(state.processes().session_id().to_owned()),
                            epoch: Some(snap.epoch_id),
                            turn: snap.turn_id,
                            round: Some(round as u64),
                            attempt: Some(u32::from(doom_retry_count) + 1),
                            ..Default::default()
                        }
                    },
                );
                let candidate: Result<_, Error> = async {
                    let outcome = tokio::select! { biased;
                        _ = cancellation.cancelled() => Err(microcrab_generate_transport::Error::Cancelled),
                        result = client.stream_admitted_outcome(&content, &usage_auditor, attempt_vars, cancellation.clone(), attempt_events) => result,
                    }.map_err(Error::from)?;
                    let mut response = outcome.response;
                    if cancellation.is_cancelled() {
                        return Err(Error::Cancelled);
                    }
                    super::vault_projection::normalize_inbound_response(state, &mut response);
                    context.validate_response_candidate(&response)?;
                    Ok((response, outcome.attempt))
                }
                .await;
                attempt_guard.finish_result(&candidate);
                match candidate {
                    Ok(outcome) => break outcome,
                    Err(error) => {
                        let resample_eligible = !cancellation.is_cancelled()
                            && matches!(&error, Error::Provider(cause) if cause.is_resample_eligible());
                        if resample_eligible && doom_retry_count < MAX_DOOM_RETRIES {
                            doom_retry_count = doom_retry_count.saturating_add(1);
                            tracing::warn!(
                                outcome = "resampled",
                                attempt = doom_retry_count,
                                max_attempts = MAX_DOOM_RETRIES,
                                epoch = content.epoch,
                                round,
                                reason = %error,
                                "Resampling model response at pre-commit step boundary"
                            );
                            continue;
                        }
                        if matches!(
                            &error,
                            Error::Cancelled
                                | Error::ProviderStatus { .. }
                                | Error::Transport
                                | Error::TransportFailure(_)
                                | Error::ProviderTimeout
                                | Error::ProviderIdleTimeout(_)
                                | Error::Provider(_)
                                | Error::Protocol(_)
                                | Error::Json(_)
                        ) || matches!(&error, Error::Limit(limit) if limit.is_pre_effect())
                        {
                            recorder
                                .record(
                                    context,
                                    Some(recorder.build_continuation(
                                        round,
                                        unattended - 1,
                                        usage.clone(),
                                        true,
                                        false,
                                    )),
                                )
                                .await?;
                            recorder.set_model_retry_ready(true);
                        }
                        return Err(error);
                    }
                }
            };
            if cancellation.is_cancelled() {
                recorder
                    .record(
                        context,
                        Some(recorder.build_continuation(
                            round,
                            unattended - 1,
                            usage.clone(),
                            true,
                            false,
                        )),
                    )
                    .await?;
                recorder.set_model_retry_ready(true);
                return Err(Error::Cancelled);
            }
            #[cfg(feature = "wasm")]
            if after_subscribed
                && let (Some(binding), Some(staged)) =
                    (round_hook_binding.as_ref(), staged_vars.as_ref())
            {
                match self
                    .run_after_round(
                        state,
                        binding,
                        &round_agent_name,
                        round_agent_mode,
                        round as u64,
                        &response,
                        &limits,
                        Arc::clone(staged),
                        auditor,
                        &cancellation,
                    )
                    .await
                    .and_then(|patched| {
                        if let Some(mut patched) = patched {
                            super::vault_projection::normalize_inbound_response(
                                state,
                                &mut patched,
                            );
                            context.validate_response_candidate(&patched)?;
                            Ok(Some(patched))
                        } else {
                            Ok(None)
                        }
                    }) {
                    Ok(Some(patched)) => response = patched,
                    Ok(None) => {}
                    Err(error) => {
                        recorder
                            .record(
                                context,
                                Some(recorder.build_continuation(
                                    round,
                                    unattended - 1,
                                    usage.clone(),
                                    true,
                                    false,
                                )),
                            )
                            .await?;
                        recorder.set_model_retry_ready(true);
                        return Err(error);
                    }
                }
            }
            // Effectful interventions are outside the safe retry region.
            recorder.set_model_retry_ready(false);
            #[cfg(feature = "wasm")]
            {
                let staged_view =
                    super::round_snapshot::StagedVariableView::new(state, staged_vars.as_ref());
                crate::observation::hooks::intervene_with_view(
                    auditor,
                    state,
                    &staged_view,
                    Moment::RoundCompleted,
                    HookPayload::RoundCompleted {
                        response: Some(response.clone()),
                        status: None,
                        usage: Some(response.usage.clone()),
                    },
                    &cancellation,
                )
                .await?;
            }
            #[cfg(not(feature = "wasm"))]
            crate::observation::hooks::intervene(
                auditor,
                state,
                Moment::RoundCompleted,
                HookPayload::RoundCompleted {
                    response: Some(response.clone()),
                    status: None,
                    usage: Some(response.usage.clone()),
                },
                &cancellation,
            )
            .await?;
            if cancellation.is_cancelled() {
                return Err(Error::Cancelled);
            }
            #[cfg(feature = "wasm")]
            if let Some(staged) = staged_vars.take() {
                let changes = staged
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take_changes();
                if !changes.is_empty() {
                    if state.is_attached() {
                        crate::state::wasm::SessionBinding::from_state(state.clone())
                            .change_batch(changes, cancellation.clone())
                            .await?;
                    } else {
                        state
                            .apply_change_batch(changes, microcrab_protocol::VariableRole::Agent)?;
                    }
                }
            }
            let assistant_index = context.admitted_items().1.len();
            context.append_response(&response)?;
            #[cfg(feature = "wasm")]
            if after_subscribed && let Some(tx) = &events {
                if !response.content.is_empty() {
                    let _ = tx.try_send(ModelEvent::TextDelta {
                        text: response.content.clone(),
                    });
                }
                for (index, call) in response.tool_calls.iter().enumerate() {
                    let _ = tx.try_send(ModelEvent::ToolCallDelta {
                        index: u32::try_from(index).unwrap_or(u32::MAX),
                        id: Some(call.id.clone()),
                        name: Some(call.name.clone()),
                        arguments: call.arguments.to_string(),
                    });
                }
                let _ = tx.try_send(ModelEvent::Finished {
                    usage: response.usage.clone(),
                });
            }
            recorder.set_model_retry_ready(false);
            recorder.observe_context(context)?;
            let (epoch, items) = context.admitted_items();
            client
                .observe_response_admitted(epoch, items, assistant_index, attempt.as_ref())
                .await;
            let usage_request = if usage_auditor
                .rewritten
                .load(std::sync::atomic::Ordering::Acquire)
            {
                None
            } else {
                usage_request
            };
            context.accept_usage_request(
                usage_request,
                recorder.request_route(&content)?,
                &response.usage,
            )?;
            recorder.observe_context(context)?;
            usage.accumulate(&response.usage);
            last_content = response.content.clone();
            sending = !response.tool_calls.is_empty();
            struct ModeBatch(Option<Arc<dyn super::tool::switch_mode::SessionControl>>);
            impl Drop for ModeBatch {
                fn drop(&mut self) {
                    if let Some(control) = &self.0 {
                        control.discard_pending_mode();
                    }
                }
            }
            let _mode_batch = ModeBatch(self.controls());
            if !sending {
                crate::observation::hooks::boundary(
                    auditor,
                    state,
                    Boundary::RoundEnded,
                    &cancellation,
                )
                .await?;
            } else {
                crate::observation::hooks::boundary(
                    auditor,
                    state,
                    Boundary::RoundSuspended,
                    &cancellation,
                )
                .await?;
                self.execute_calls(
                    state,
                    context,
                    &response,
                    auditor,
                    &cancellation,
                    recorder,
                    client,
                )
                .await?;
                crate::observation::hooks::boundary(
                    auditor,
                    state,
                    Boundary::RoundResumed,
                    &cancellation,
                )
                .await?;
                crate::observation::hooks::boundary(
                    auditor,
                    state,
                    Boundary::RoundEnded,
                    &cancellation,
                )
                .await?;
            }
            if let Some(control) = self.controls() {
                control.apply_pending_mode()?;
                control.dispatch_pending_mode_changed(&cancellation).await?;
            }
            let next_round = round.checked_add(1).ok_or_else(|| {
                crate::budget::reject(crate::LimitKind::Arithmetic, "round ordinal overflow")
            })?;
            if sending {
                recorder
                    .record(
                        context,
                        Some(recorder.build_continuation(
                            next_round,
                            unattended,
                            usage.clone(),
                            false,
                            false,
                        )),
                    )
                    .await?;
            }
            let boundary_output_tokens = if sending {
                recorder
                    .resolve_output_tokens(limits.max_output_tokens)
                    .await?
            } else {
                output_tokens
            };
            recorder
                .compact_boundary(
                    context,
                    sending.then(|| {
                        recorder.build_continuation(
                            next_round,
                            unattended,
                            usage.clone(),
                            false,
                            false,
                        )
                    }),
                    !sending,
                    boundary_output_tokens,
                    &cancellation,
                )
                .await?;
            next_output_tokens = Some(boundary_output_tokens);
            round = next_round;
        }
    }

    #[cfg(feature = "wasm")]
    #[expect(
        clippy::too_many_arguments,
        reason = "Before-round hook borrows distinct Context request, agent binding, limits and staged Vars"
    )]
    async fn run_before_round(
        &self,
        state: &State,
        binding: &super::wasm::AgentLifecycle,
        agent_name: &str,
        mode: Option<String>,
        round_id: u64,
        content: &microcrab_generate_transport::Content,
        limits: &crate::Limits,
        staged_vars: Arc<std::sync::Mutex<super::round_snapshot::StagedRoundVars>>,
        auditor: &dyn Auditor,
        cancellation: &CancellationToken,
    ) -> Result<Option<microcrab_generate_transport::Content>, Error> {
        let snapshot_state = state.snapshot();
        let identity = super::round_snapshot::RoundSnapshotIdentity {
            session_id: state.processes().session_id().to_owned(),
            epoch_id: snapshot_state.epoch_id,
            turn_id: snapshot_state.turn_id.unwrap_or(0),
            round_id,
            edge: microcrab_agent_types::RoundEdge::BeforeRound,
        };
        let max_bytes = if content.max_bytes > 0 {
            limits.max_context_bytes.min(content.max_bytes)
        } else {
            limits.max_context_bytes
        };
        let snapshot_limits =
            super::round_snapshot::RoundSnapshotLimits::for_context_budget(max_bytes);
        let handle = super::round_snapshot::RoundSnapshotHandle::from_content(
            identity,
            content,
            snapshot_limits,
        )?;
        let _guard = super::round_snapshot::RoundSnapshotGuard::new(handle.clone());
        self.dispatch_round_edge(
            state,
            binding,
            agent_name,
            mode,
            microcrab_agent_types::RoundEdge::BeforeRound,
            round_id,
            handle.clone(),
            staged_vars,
            auditor,
            cancellation,
        )
        .await?;
        let metrics = handle.metrics();
        tracing::debug!(
            edge = "before-round",
            round_id,
            copied_bytes = metrics.copied_bytes,
            total_patches = metrics.total_patches,
            revision = metrics.revision,
            "Completed before-round guest hook"
        );
        handle.apply_to_content_if_changed(content)
    }

    #[cfg(feature = "wasm")]
    #[expect(
        clippy::too_many_arguments,
        reason = "After-round hook borrows distinct Response, agent binding, limits and staged Vars"
    )]
    async fn run_after_round(
        &self,
        state: &State,
        binding: &super::wasm::AgentLifecycle,
        agent_name: &str,
        mode: Option<String>,
        round_id: u64,
        response: &Response,
        limits: &crate::Limits,
        staged_vars: Arc<std::sync::Mutex<super::round_snapshot::StagedRoundVars>>,
        auditor: &dyn Auditor,
        cancellation: &CancellationToken,
    ) -> Result<Option<Response>, Error> {
        let snapshot_state = state.snapshot();
        let identity = super::round_snapshot::RoundSnapshotIdentity {
            session_id: state.processes().session_id().to_owned(),
            epoch_id: snapshot_state.epoch_id,
            turn_id: snapshot_state.turn_id.unwrap_or(0),
            round_id,
            edge: microcrab_agent_types::RoundEdge::AfterRound,
        };
        let snapshot_limits = super::round_snapshot::RoundSnapshotLimits::for_context_budget(
            limits.max_context_bytes,
        );
        let handle = super::round_snapshot::RoundSnapshotHandle::from_response(
            identity,
            response,
            snapshot_limits,
        )?;
        let _guard = super::round_snapshot::RoundSnapshotGuard::new(handle.clone());
        self.dispatch_round_edge(
            state,
            binding,
            agent_name,
            mode,
            microcrab_agent_types::RoundEdge::AfterRound,
            round_id,
            handle.clone(),
            staged_vars,
            auditor,
            cancellation,
        )
        .await?;
        let metrics = handle.metrics();
        tracing::debug!(
            edge = "after-round",
            round_id,
            copied_bytes = metrics.copied_bytes,
            total_patches = metrics.total_patches,
            revision = metrics.revision,
            "Completed after-round guest hook"
        );
        handle.apply_to_response_if_changed(response)
    }

    #[cfg(feature = "wasm")]
    #[expect(
        clippy::too_many_arguments,
        reason = "Round dispatch reserves execution identity, admits lifecycle scope and joins callback"
    )]
    async fn dispatch_round_edge(
        &self,
        state: &State,
        binding: &super::wasm::AgentLifecycle,
        agent_name: &str,
        mode: Option<String>,
        edge: microcrab_agent_types::RoundEdge,
        round_id: u64,
        snapshot: super::round_snapshot::RoundSnapshotHandle,
        staged_vars: Arc<std::sync::Mutex<super::round_snapshot::StagedRoundVars>>,
        auditor: &dyn Auditor,
        cancellation: &CancellationToken,
    ) -> Result<(), Error> {
        use crate::policy::InvocationSubject;
        use crate::runtime::execution::{ExecutionSnapshot, FinalOutput};
        use std::sync::atomic::{AtomicU64, Ordering};

        static ROUND_SEQ: AtomicU64 = AtomicU64::new(1);

        if cancellation.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let snapshot_state = state.snapshot();
        let session_id = state.processes().session_id().to_owned();
        let timeout_ms = snapshot_state.limits.lifecycle_timeout_ms;
        let seq = ROUND_SEQ.fetch_add(1, Ordering::Relaxed);
        let subject = InvocationSubject::AgentLifecycle {
            component: binding.component().into(),
            event: format!("round:{}", edge.as_str()),
        };
        let call_id = format!("agent-round:{seq}:{}", binding.component());
        let mut row = ExecutionSnapshot::new(
            session_id.clone(),
            call_id.clone(),
            String::new(),
            agent_name.to_owned(),
            mode.clone(),
        );
        row.subject = subject.clone();
        let executions = state.executions();
        let execution_id = executions.admit_detached(row, cancellation.clone())?;

        let mut invocation = ToolContext::new(
            state.clone(),
            state.processes(),
            cancellation.child_token(),
            call_id,
            String::new(),
            session_id.clone(),
            agent_name.to_owned(),
            mode,
        );
        invocation.subject = subject;
        invocation.execution_id = Some(execution_id);

        if let Err(err) = self.admit_lifecycle(binding, &mut invocation) {
            let runtime_err = err.into_runtime_error();
            executions.finish_error(execution_id, &runtime_err).await;
            return Err(runtime_err);
        }

        let event = super::wasm::round_hooks::RoundHookEvent {
            session_id,
            epoch_id: snapshot_state.epoch_id,
            turn_id: snapshot_state.turn_id.unwrap_or(0),
            round_id,
            edge,
            revision: 1,
        };
        let mut round_hook_guard = crate::observation::lifecycle::LifecycleSpanGuard::start(
            auditor,
            microcrab_auditor::LifecycleSpanKind::RoundHook,
            || crate::observation::lifecycle::SpanMeta {
                session_id: Some(event.session_id.clone()),
                epoch: Some(event.epoch_id),
                turn: (event.turn_id != 0).then_some(event.turn_id),
                round: Some(round_id),
                call_id: Some(invocation.call_id.clone()),
                hook_name: Some(edge.as_str().into()),
                ..Default::default()
            },
        );
        let dispatch_result = binding
            .dispatch_round(invocation, event, snapshot, staged_vars, timeout_ms)
            .await;
        if matches!(
            &dispatch_result,
            Err(Error::Cancelled | Error::ExecutionInterrupted | Error::Closed)
        ) || cancellation.is_cancelled()
        {
            round_hook_guard.request_cancel(Some("cancelled"));
        }
        round_hook_guard.finish_result(&dispatch_result);
        match dispatch_result {
            Ok(()) => {
                executions
                    .complete_detached(
                        execution_id,
                        FinalOutput {
                            content: "Agent round hook settled".into(),
                            failure: None,
                            attachments: Vec::new(),
                        },
                    )
                    .await?;
                Ok(())
            }
            Err(err) => {
                executions.finish_error(execution_id, &err).await;
                Err(err)
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Execution borrows the real client admission observation port"
    )]
    async fn execute_calls(
        &self,
        state: &State,
        context: &mut Context,
        response: &Response,
        auditor: &dyn Auditor,
        cancellation: &CancellationToken,
        recorder: &impl RoundRecorder,
        client: &dyn Client,
    ) -> Result<(), Error> {
        let crate::SessionState {
            limits,
            slash_item_prefixes,
            ..
        } = state.snapshot();
        let tool_registry = self.registry();
        // The assistant was appended before entering this batch; execution order
        // can differ from the canonical order when pending-work waits are deferred.
        let assistant_index = context.admitted_items().1.len().checked_sub(1);
        let mut ordered = response
            .tool_calls
            .iter()
            .cloned()
            .enumerate()
            .collect::<Vec<_>>();
        ordered.sort_by_key(|(_, call)| is_pending_work_wait(call));
        let mut pending = ordered
            .into_iter()
            .map(|(slot, call)| {
                (
                    slot,
                    call,
                    None,
                    super::tool::injection::LiteralMask::default(),
                    0usize,
                    None::<crate::observation::lifecycle::LifecycleSpanGuard<&dyn Auditor>>,
                    None::<super::execution::capture::OutputCaptureSpec>,
                )
            })
            .collect::<std::collections::VecDeque<_>>();
        while let Some((
            call_index,
            mut normalized,
            prepared,
            mut literal_mask,
            mut text_conversions,
            deferred_guard,
            mut capture_spec,
        )) = pending.pop_front()
        {
            if cancellation.is_cancelled() {
                return Err(Error::Cancelled);
            }
            let mut tool_guard = deferred_guard.unwrap_or_else(|| {
                crate::observation::lifecycle::LifecycleSpanGuard::start(
                    auditor,
                    microcrab_auditor::LifecycleSpanKind::ToolInvocation,
                    || {
                        let snap = state.snapshot();
                        crate::observation::lifecycle::SpanMeta {
                            session_id: Some(state.processes().session_id().to_owned()),
                            epoch: Some(snap.epoch_id),
                            turn: snap.turn_id,
                            round: snap.round_id,
                            call_id: Some(normalized.id.clone()),
                            tool_name: Some(normalized.name.clone()),
                            ..Default::default()
                        }
                    },
                )
            });
            // One admission clock survives a deferred pending-work wait. It measures this
            // foreground invocation through its returned result/receipt, not the
            // lifetime of background work represented by that receipt.
            let clock = prepared.unwrap_or_else(|| {
                (
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .ok()
                        .and_then(|duration| u64::try_from(duration.as_millis()).ok()),
                    Instant::now(),
                )
            });
            let mut expansion_error = None;
            if prepared.is_none() {
                let hook_res = crate::observation::hooks::intervene_recorded(
                    auditor,
                    state,
                    Moment::ToolCall,
                    HookPayload::ToolCall {
                        name: normalized.name.clone(),
                        arguments: normalized.arguments.clone(),
                    },
                    cancellation,
                    AuditBody {
                        tool_call_id: Some(normalized.id.clone()),
                        tool_presentation: tool_registry.interaction_presentation(&normalized.name),
                        started_at_unix_ms: clock.0,
                        ..Default::default()
                    },
                )
                .await;
                let injection = match hook_res {
                    Ok(injection) => injection,
                    Err(error) => {
                        tool_guard.finish_error(&error);
                        return Err(error);
                    }
                };
                if let Some(arguments) = injection.tool_arguments {
                    normalized.arguments = arguments;
                }
                text_conversions = tool_registry.convert_text_arguments(&mut normalized);
                #[cfg(feature = "wasm")]
                tool_registry.apply_glob_path_default(&mut normalized);
                // Strip runtime-injected `_into` BEFORE variable/secret expansion, schema
                // validation, permission matching, and Guest/MCP dispatch.
                match tool_registry.strip_into_argument(&mut normalized) {
                    Ok(spec) => capture_spec = spec,
                    Err(error) => expansion_error = Some(error),
                }
                // Visible expansion is a derived copy. Context and the ToolCall audit
                // retain the authored or hook-replaced placeholders.
                if expansion_error.is_none() && !tool_registry.uses_literal_sources(&normalized) {
                    match super::tool::injection::expand_dispatch(
                        &normalized.arguments,
                        state,
                        limits.max_context_bytes,
                        cancellation,
                    )
                    .await
                    {
                        Ok((arguments, mask)) => {
                            if normalized.name == "job"
                                && super::execution::job::is_redirect(&arguments)
                            {
                                expansion_error = Some(Error::tool(
                                    "job redirect action and selectors must be authored literally",
                                ));
                            } else {
                                normalized.arguments = arguments;
                                literal_mask = mask;
                            }
                        }
                        Err(error) => {
                            let enriched = error
                                .to_string()
                                .strip_prefix("unknown variable ")
                                .and_then(|key| {
                                    state
                                        .executions()
                                        .active_pending_capture_handle(key)
                                        .map(|handle| {
                                            Error::tool_dynamic(format!(
                                                "variable '{key}' is pending capture from running execution {handle}; call job wait first"
                                            ))
                                        })
                                });
                            expansion_error = Some(enriched.unwrap_or(error));
                        }
                    }
                }
                if expansion_error.is_none() {
                    // Restoring or replacing arguments may create a cross-plane wait. Defer
                    // it without repeating the hook or its committed variables.
                    if is_pending_work_wait(&normalized)
                        && pending
                            .iter()
                            .any(|(_, call, _, _, _, _, _)| !is_pending_work_wait(call))
                    {
                        pending.push_back((
                            call_index,
                            normalized,
                            Some(clock),
                            literal_mask,
                            text_conversions,
                            Some(tool_guard),
                            capture_spec,
                        ));
                        continue;
                    }
                }
            }
            if normalized.name == "job"
                && let Some(action) = normalized
                    .arguments
                    .get("action")
                    .and_then(serde_json::Value::as_str)
                    .and_then(crate::runtime::execution::job::canonical)
            {
                normalized.arguments["action"] = serde_json::json!(action);
            }
            // Start discovery resolves new Agent/mode eligibility. Existing-child
            // controls retain their exact target and are checked by the parent's
            // relationship owner after ordinary current-policy admission.
            let delegate_error = if normalized.name == "delegate"
                && normalized
                    .arguments
                    .get("action")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("start")
                    == "start"
            {
                let target = normalized
                    .arguments
                    .get("target")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let requested_mode = normalized
                    .arguments
                    .get("mode")
                    .and_then(serde_json::Value::as_str);
                match state.resolve_delegate(target, requested_mode) {
                    Ok((target, mode)) => {
                        normalized.arguments["target"] = serde_json::json!(target);
                        normalized.arguments["mode"] = serde_json::json!(mode);
                        None
                    }
                    Err(error) => Some(error),
                }
            } else {
                None
            };
            let call = &normalized;
            // Registry ownership replaces call/turn CancelOnDrop after transfer.
            let tool_token = CancellationToken::new();
            let snapshot_config = self
                .permission
                .snapshot()
                .map(|s| s.config)
                .unwrap_or_default();
            let session_id = state.processes().session_id().to_owned();
            let agent = if snapshot_config.agent.is_empty() {
                "default".to_owned()
            } else {
                snapshot_config.agent.clone()
            };
            let mode = if snapshot_config.mode.is_empty() {
                state.snapshot().selected_mode
            } else {
                Some(snapshot_config.mode.clone())
            };
            let invocation = ToolContext::new(
                state.clone(),
                state.processes(),
                tool_token,
                call.id.clone(),
                call.name.clone(),
                session_id,
                agent,
                mode,
            );
            let mut invocation = invocation;
            let action_error = expansion_error
                .or_else(|| {
                    capture_spec.as_ref().and_then(|spec| {
                        state
                            .check_agent_capture_destination(&spec.key, spec.is_secret())
                            .err()
                    })
                })
                .or_else(|| tool_registry.clone().validate(call).err())
                .or_else(|| {
                    if call.name == "job" {
                        crate::runtime::execution::job::validate(&call.arguments)
                            .and_then(|_| {
                                crate::runtime::execution::job::bind_redirect_destination(
                                    &call.arguments,
                                    &mut invocation,
                                )
                            })
                            .err()
                    } else {
                        delegate_error
                    }
                });
            use crate::policy::{PermissionError, PermissionRequest};
            invocation.literal_mask = literal_mask;
            let observation_interrupt = (tool_registry.clone().origin(&call.name)
                == Some(super::tool::ToolOrigin::Builtin)
                && call.name == "job"
                && call
                    .arguments
                    .get("action")
                    .and_then(serde_json::Value::as_str)
                    == Some("wait"))
            .then(CancellationToken::new);
            invocation.observation_interrupt = observation_interrupt.clone();
            let executions = state.executions();
            let mut descriptor = super::execution::ExecutionSnapshot::new(
                invocation.session_id.clone(),
                call.id.clone(),
                call.name.clone(),
                invocation.agent.clone(),
                invocation.mode.clone(),
            );
            // The invocation source survives UI projection truncation. Serialization
            // failure stays explicitly unavailable instead of hiding the call.
            descriptor.arguments = serde_json::to_string(&call.arguments).ok();
            let reserved =
                executions.admit_detached(descriptor, invocation.cancellation.clone())?;
            if let Some(spec) = capture_spec.clone() {
                executions.install_capture(reserved, spec)?;
            }
            invocation.execution_id = Some(reserved);
            executions.mark(reserved, super::execution::ExecutionStatus::Waiting);
            recorder.record_task_admission(context).await?;
            let invocation_cancellation = invocation.cancellation.clone();
            let issuer = context.review_issuer(1024, &slash_item_prefixes);
            let dispatch_call = call;
            let mut admission_error = None;
            let mut invocation_cancelled = false;
            if action_error.is_none() {
                let snapshot = self
                    .permission
                    .snapshot()
                    .map_err(|e| Error::config_with_private(e.public_reason(), e.to_string()))?;
                invocation.tool_description = tool_registry
                    .tool_description(&call.name)
                    .map(str::to_owned);
                let request = PermissionRequest {
                    subject: invocation.subject.clone(),
                    session_id: invocation.session_id.clone(),
                    call_id: invocation.call_id.clone(),
                    agent: snapshot.config.agent.clone(),
                    mode: snapshot.config.mode.clone(),
                    tool: call.name.clone(),
                    arguments: dispatch_call.arguments.clone(),
                    revision: snapshot.revision,
                    confirmation: None,
                };
                let component = tool_registry.admission_identity(&call.name);
                let result = tokio::select! { biased;
                    _ = cancellation.cancelled() => { executions.finish_error(reserved, &Error::Cancelled).await; return Err(Error::Cancelled); },
                    result = self.permission.admit(&request, &invocation, &issuer, component) => result,
                };
                match result {
                    Ok(proof) => invocation.admission = Some(proof),
                    Err(PermissionError::Cancelled) => invocation_cancelled = true,
                    Err(error) => admission_error = Some(error),
                }
            }
            let allowed = invocation.admission.is_some();
            let mut worker_cleanup_unacknowledged = None;
            let result = if invocation_cancelled || invocation_cancellation.is_cancelled() {
                Err(Error::Cancelled)
            } else if let Some(error) = action_error {
                Err(error)
            } else if allowed {
                // Secret placeholders remain until the sealed resolver. Image
                // dispatch additionally checks its exact bound policy witness.
                let prepared = tool_registry
                    .resolve_call(dispatch_call, &mut invocation)
                    .and_then(|resolved| {
                        executions.install_redaction(reserved, invocation.redaction_handle())?;
                        Ok(resolved)
                    });
                match prepared {
                    Err(error) => Err(error),
                    Ok(owned_call) => {
                        let mut descriptor = super::execution::ExecutionSnapshot::new(
                            invocation.session_id.clone(),
                            call.id.clone(),
                            call.name.clone(),
                            invocation.agent.clone(),
                            invocation.mode.clone(),
                        );
                        descriptor.execution_id = reserved;
                        let registry = tool_registry.clone();
                        let delegate = self.delegate.clone();
                        let controls = self.controls();
                        let reply_owner = self.reply_owner.get().cloned();
                        let execution_cancellation = invocation.cancellation.clone();
                        match executions.start(
                            descriptor,
                            execution_cancellation,
                            move |progress| {
                                invocation.execution_id = Some(progress.execution_id());
                                invocation.execution_progress = Some(progress);
                                async move {
                                    if registry.origin(&owned_call.name)
                                        == Some(super::tool::ToolOrigin::Builtin)
                                        && owned_call.name == "delegate"
                                    {
                                        super::tool::delegate::execute(
                                            delegate.as_deref(),
                                            &owned_call.arguments,
                                            invocation,
                                        )
                                        .await
                                    } else if registry.origin(&owned_call.name)
                                        == Some(super::tool::ToolOrigin::Builtin)
                                        && owned_call.name == "switch_mode"
                                    {
                                        super::tool::switch_mode::execute(
                                            controls.as_deref(),
                                            &owned_call.arguments,
                                            invocation,
                                        )
                                    } else {
                                        registry
                                            .execute(
                                                &owned_call,
                                                invocation,
                                                reply_owner.and_then(|owner| owner.upgrade()),
                                            )
                                            .await
                                    }
                                }
                            },
                        ) {
                            Err(error) => Err(error),
                            Ok(mut execution) => {
                                execution.activate()?;
                                recorder.record_tool_executed();
                                // Tools own observation/yield and self-reported timeouts. Waiting
                                // for a question or a long tool is not Runtime timeout evidence.
                                let redirect = call.name == "job"
                                    && super::execution::job::is_redirect(&call.arguments);
                                let mut join_guard =
                                    crate::observation::lifecycle::LifecycleSpanGuard::start(
                                        auditor,
                                        microcrab_auditor::LifecycleSpanKind::JoinWait,
                                        || {
                                            let snap = state.snapshot();
                                            crate::observation::lifecycle::SpanMeta {
                                                parent_span_id: tool_guard.span_id(),
                                                session_id: Some(
                                                    state.processes().session_id().to_owned(),
                                                ),
                                                epoch: Some(snap.epoch_id),
                                                turn: snap.turn_id,
                                                round: snap.round_id,
                                                call_id: Some(call.id.clone()),
                                                tool_name: Some(call.name.clone()),
                                                hook_name: Some("tool_wait".into()),
                                                ..Default::default()
                                            }
                                        },
                                    );
                                let (result, cleanup_unacknowledged) = loop {
                                    tokio::select! {
                                        biased;
                                        _ = cancellation.cancelled() => {
                                            tool_guard.request_cancel(Some("cancelled"));
                                            join_guard.request_cancel(Some("cancelled"));
                                            let cancelled = executions.cancel(execution.id).await;
                                            let (result, cleanup_unacknowledged) = execution.wait_output().await;
                                            if redirect {
                                                // Preserve the receipt from a redirect that committed before cancellation.
                                                break (result, cleanup_unacknowledged);
                                            }
                                            break (cancelled.and(Err(Error::Cancelled)), cleanup_unacknowledged);
                                        },
                                        completion = execution.wait_output() => break completion,
                                        _ = recorder.wait_for_steer(), if observation_interrupt
                                            .as_ref().is_some_and(|signal| !signal.is_cancelled()) => {
                                            // Only the read-only observation is interrupted. Job
                                            // returns its own final result through normal recording.
                                            if let Some(signal) = &observation_interrupt {
                                                signal.cancel();
                                            }
                                        },
                                    }
                                };
                                join_guard.finish_result(&result);
                                // A Buffered return transfers lifetime to its Session owner.
                                execution.detach();
                                worker_cleanup_unacknowledged = cleanup_unacknowledged;
                                match result {
                                    Err(Error::Closed | Error::ExecutionInterrupted)
                                        if redirect =>
                                    {
                                        Err(super::execution::job::uncertain_redirect(reserved))
                                    }
                                    result => result,
                                }
                            }
                        }
                    }
                }
            } else {
                Err(admission_error
                    .unwrap_or(PermissionError::Denied)
                    .into_runtime_error())
            };
            let mut result = result;
            let cleanup_unacknowledged = match (worker_cleanup_unacknowledged, &result) {
                (Some(unacknowledged), _) => unacknowledged,
                (None, Err(error)) => executions.finish_unsettled_error(reserved, error).await,
                (None, Ok(_)) => false,
            };
            let mut secret_capture_error_feedback = None;
            if let Some(spec) = &capture_spec
                && !matches!(&result, Err(Error::Cancelled) if cancellation.is_cancelled())
                && !matches!(&result, Err(Error::Limit(_)))
            {
                let _ = super::tool::capture::flush_captures(
                    state,
                    &executions,
                    Some(&[reserved]),
                    cancellation,
                )
                .await;
                let row = executions.get(reserved).ok();
                let is_retained_buffer = row.as_ref().is_some_and(|r| {
                    r.output_availability == Some(super::execution::OutputAvailability::Retained)
                });
                let is_pending = row.as_ref().is_some_and(|r| r.status.is_pending());
                let is_succeeded = row
                    .as_ref()
                    .is_some_and(|r| r.status == super::execution::ExecutionStatus::Succeeded);
                if is_retained_buffer && !is_pending {
                    if is_succeeded || spec.is_secret() {
                        let _ = executions.release(reserved, cancellation.clone()).await;
                    }
                    if result.is_ok()
                        && let Some(meta) = executions.capture_metadata(reserved)
                    {
                        let receipt = super::tool::capture::format_capture_receipt(&meta);
                        result = Ok(super::execution::ResolvedOutput::text(receipt));
                    }
                } else if is_retained_buffer {
                    if result.is_ok()
                        && let Ok(receipt) = executions.receipt(reserved, false)
                    {
                        result = Ok(super::execution::ResolvedOutput::text(receipt));
                    }
                } else if result.is_ok() {
                    if let Some(meta) = executions.capture_metadata(reserved) {
                        let receipt = super::tool::capture::format_capture_receipt(&meta);
                        executions.replace_captured_final_result(reserved, &receipt);
                        result = Ok(super::execution::ResolvedOutput::text(receipt));
                    }
                } else if spec.is_secret() {
                    let reason = result
                        .as_ref()
                        .err()
                        .and_then(Error::public_reason)
                        .unwrap_or("tool_failed");
                    let receipt = super::tool::capture::format_failed_capture_receipt(spec, reason);
                    executions.replace_captured_final_result(reserved, &receipt);
                    secret_capture_error_feedback = Some(receipt);
                }
            }
            // Some valid output receipts carry a failed terminal execution while
            // the invocation still returns a body to Context. Read the exact
            // reservation, never infer its outcome from that body.
            use super::execution::ExecutionStatus;
            let terminal_status = match executions.get(reserved).ok().map(|row| row.status) {
                Some(ExecutionStatus::Failed) => Some("failed"),
                Some(ExecutionStatus::Cancelled) => Some("cancelled"),
                Some(ExecutionStatus::Interrupted) => Some("interrupted"),
                _ if matches!(&result, Err(Error::Cancelled)) => Some("cancelled"),
                _ if result.is_err() => Some("failed"),
                _ => None,
            };
            // Use one canonical safe error projection for both the admitted
            // model feedback and ToolResult audit (media retains metadata only).
            let error_feedback = secret_capture_error_feedback.or_else(|| {
                result.as_ref().err().map(|error| match error {
                    Error::ToolFailure(failure) => {
                        serde_json::json!({"content":"","failure":failure}).to_string()
                    }
                    _ => executions.redacted_error_result(reserved, error),
                })
            });
            let note = (text_conversions != 0).then_some(TEXT_ARGUMENT_CONVERSION_NOTE);
            let with_note = |mut content: String| {
                if let Some(note) = note {
                    content.push_str(note);
                }
                content
            };
            // Every returned outcome, including terminal errors, is observable.
            // ToolResult never enters the intervention lane.
            let snapshot = state.snapshot();
            let payload = match &result {
                Ok(output) => HookPayload::ToolResult {
                    result: Some(super::execution::ResolvedOutput::observation_text(
                        &with_note(output.content.clone()),
                        &output.attachments,
                    )?),
                    error: None,
                },
                Err(_) => HookPayload::ToolResult {
                    result: None,
                    error: error_feedback.clone().map(with_note),
                },
            };
            let retention = if let HookPayload::ToolResult { result, error } = &payload
                && let Some(content) = result.as_ref().or(error.as_ref())
            {
                executions.retain_invocation_result(reserved, content)
            } else {
                Ok(())
            };
            auditor.publish(
                Moment::ToolResult,
                AuditBody {
                    epoch: snapshot.epoch_id,
                    turn_id: snapshot.turn_id,
                    round: snapshot.round_id,
                    tool_call_id: Some(call.id.clone()),
                    tool_execution_id: Some(reserved.0),
                    tool_presentation: tool_registry.interaction_presentation(&call.name),
                    started_at_unix_ms: clock.0,
                    elapsed_ms: u64::try_from(clock.1.elapsed().as_millis()).ok(),
                    payload,
                    ..Default::default()
                },
            );
            if matches!(terminal_status, Some("cancelled") | Some("interrupted")) {
                tool_guard.request_cancel(terminal_status);
                tool_guard.complete(
                    microcrab_auditor::LifecycleSpanOutcome::Cancelled,
                    terminal_status,
                );
            } else {
                tool_guard.finish_result(&result);
            }
            if let Err(fault) = recorder.check_tool_settlement(cleanup_unacknowledged) {
                return Err(result.err().unwrap_or(fault));
            }
            retention?;
            let output = match result {
                Ok(output) => output,
                Err(Error::Cancelled) if cancellation.is_cancelled() => {
                    return Err(Error::Cancelled);
                }
                Err(Error::Cancelled) => super::execution::ResolvedOutput::text(
                    error_feedback.unwrap_or_else(|| Error::Cancelled.tool_diagnostic().result_json()),
                ),
                Err(Error::Limit(message)) => return Err(Error::Limit(message)),
                Err(error)
                    if tool_registry.origin(&call.name) == Some(super::tool::ToolOrigin::DialogueReply)
                        && error.tool_diagnostic().effects
                            == crate::observation::diagnostics::EffectKnowledge::MayHaveOccurred =>
                {
                    // Do not continue this Turn under an unacknowledged append.
                    return Err(error);
                }
                Err(error) => {
                    super::execution::ResolvedOutput::text(
                        error_feedback.unwrap_or_else(|| error.tool_diagnostic().result_json()),
                    )
                }
            };
            let parts = output
                .attachments
                .into_iter()
                .map(super::execution::MediaAttachment::into_part)
                .collect();
            context.append_tool_result_with_parts(
                call.id.clone(),
                with_note(output.content),
                parts,
            )?;
            recorder.observe_context(context)?;
            let (epoch, items) = context.admitted_items();
            if let Some(assistant_index) = assistant_index {
                client
                    .observe_tool_result_admitted(
                        epoch,
                        items,
                        assistant_index,
                        call_index,
                        reserved.0,
                        terminal_status,
                    )
                    .await;
            } else {
                client.observe_admitted(epoch, items, None).await;
            }
            executions.acknowledge_result_delivered(reserved);
            recorder.observe_context(context)?;
        }
        Ok(())
    }
}

fn is_pending_work_wait(call: &microcrab_protocol::ToolCall) -> bool {
    call.name == "sleep"
        && call
            .arguments
            .get("time_ms")
            .and_then(serde_json::Value::as_i64)
            == Some(-1)
}
const TEXT_ARGUMENT_CONVERSION_NOTE: &str = "\n[Runtime: schema-opted-in textual argument conversion applied on the execution copy. Original tool-call evidence is unchanged.]";

impl RuntimeHandler for Runtime {
    async fn execute_turn(
        &self,
        state: &SessionState,
        context: &mut Context,
        client: &dyn Client,
        auditor: &dyn Auditor,
        cancellation: CancellationToken,
    ) -> Result<TurnOutcome, Error> {
        self.execute_live(
            &State::from_snapshot(state.clone()),
            context,
            client,
            auditor,
            cancellation,
            &NoopRecorder,
            None,
            None,
        )
        .await
    }
}

/// One settled boundary chooses whether there is real input for another request.
#[derive(Default)]
pub(crate) struct StepAdmission {
    pub user: bool,
    pub send: bool,
    pub blocked: bool,
}

pub(crate) async fn start_round(
    state: &State,
    round: usize,
    auditor: &dyn Auditor,
    cancellation: &CancellationToken,
) -> Result<(), Error> {
    state.update(|snapshot| snapshot.round_id = Some(round as u64));
    let scope = state.snapshot();
    state
        .cache_points()
        .begin(scope.epoch_id, scope.turn_id.unwrap_or(0), round as u64)?;
    crate::observation::hooks::boundary(auditor, state, Boundary::RoundStarted, cancellation).await
}

/// Commits only settled model/tool batches; no partial generated call is recoverable.
pub(crate) trait RoundRecorder: Send + Sync {
    fn check_tool_settlement(&self, cleanup_unacknowledged: bool) -> Result<(), Error> {
        if cleanup_unacknowledged {
            return Err(Error::ExecutionInterrupted);
        }
        Ok(())
    }

    fn wait_for_steer(&self) -> impl std::future::Future<Output = ()> + Send {
        std::future::pending()
    }
    fn request_route(&self, _: &crate::context::Content) -> Result<Option<String>, Error> {
        Ok(None)
    }
    fn resolve_output_tokens(
        &self,
        fallback: u32,
    ) -> impl std::future::Future<Output = Result<u32, Error>> + Send {
        async move { Ok(fallback) }
    }
    fn compact_boundary(
        &self,
        _: &mut Context,
        _: Option<RoundContinuation>,
        _: bool,
        _: u32,
        _: &CancellationToken,
    ) -> impl std::future::Future<Output = Result<(), Error>> + Send {
        async { Ok(()) }
    }
    fn round_exhaustion(&self) -> crate::budget::Exhaustion {
        crate::budget::Exhaustion::Stop
    }
    fn stop_at_round_limit(&self) {}
    /// Transient evidence, set only after durable recording of an unadmitted attempt.
    fn set_model_retry_ready(&self, _ready: bool) {}
    #[expect(
        clippy::too_many_arguments,
        reason = "One boundary borrows the existing execution owners without a second loop"
    )]
    fn admit_step(
        &self,
        state: &State,
        context: &mut Context,
        allow_framework: bool,
        sending: bool,
        round: usize,
        auditor: &dyn Auditor,
        cancellation: &CancellationToken,
    ) -> impl std::future::Future<Output = Result<StepAdmission, Error>> + Send {
        async move {
            if sending && !allow_framework {
                return Ok(StepAdmission {
                    blocked: true,
                    ..Default::default()
                });
            }
            if sending {
                start_round(state, round, auditor, cancellation).await?;
                context.synchronize_state(&state.model_variables()?)?;
            }
            Ok(StepAdmission {
                user: false,
                send: sending,
                blocked: false,
            })
        }
    }

    fn observe_context(&self, _: &Context) -> Result<(), Error> {
        Ok(())
    }
    fn record_task_admission(
        &self,
        _: &Context,
    ) -> impl std::future::Future<Output = Result<(), Error>> + Send {
        async { Ok(()) }
    }
    fn record_tool_executed(&self) {}
    fn build_continuation(
        &self,
        next_round: usize,
        unattended_rounds: usize,
        usage: Usage,
        request_prepared: bool,
        state_observation_pending: bool,
    ) -> RoundContinuation {
        RoundContinuation {
            next_round,
            unattended_rounds,
            usage,
            request_prepared,
            state_observation_pending,
            pending_slash: None,
            turn_tool_calls_executed: 0,
            turn_start_item_index: None,
        }
    }
    fn record(
        &self,
        context: &Context,
        continuation: Option<RoundContinuation>,
    ) -> impl std::future::Future<Output = Result<(), Error>> + Send;
}
struct NoopRecorder;
impl RoundRecorder for NoopRecorder {
    async fn record(&self, _: &Context, _: Option<RoundContinuation>) -> Result<(), Error> {
        Ok(())
    }
}
