//! Whole-chain admission and invocation-pinned authority. No operation policy lives here.
use super::*;
use crate::runtime::tool::ToolContext;

/// Unforgeable, non-serializable authority for one approved invocation. Cloning
/// carries that same authority into its continuations, never into a new call.
pub struct AdmittedInvocation {
    // 0 original/unentered, 1 resolved/unentered, 2 original/entered,
    // 3 resolved/entered. A single CAS owns binding versus dispatch races.
    dispatch_state: std::sync::atomic::AtomicU8,
    processes: Arc<dyn crate::runtime::execution::process::ProcessControl>,
    state: crate::State,
    agent: String,
    mode: Option<String>,
    session_id: String,
    call_id: String,
    execution_id: Option<crate::runtime::execution::ExecutionId>,
    subject: InvocationSubject,
    tool: String,
    component: Option<String>,
    arguments: serde_json::Value,
    file_version_policy_arguments: Option<Arc<serde_json::Value>>,
    cancellation: CancellationToken,
    grants: std::sync::Mutex<Vec<super::grants::StagedGrant>>,
    interactions: Vec<Arc<dyn PermissionInteraction>>,
    witness: AdmissionWitness,
    subordinate: bool,
    owners: Vec<OwnerAdmission>,
    confirmation_cache: std::sync::Mutex<std::collections::BTreeMap<(String, String), bool>>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AdmissionSource {
    Static,
    ResolvedAsk,
    DelegatedGrant,
    ConditionalBranch,
}
#[derive(Clone)]
struct OwnerAdmission {
    owner: Arc<PermissionController>,
    snapshot: PolicySnapshot,
    action: Action,
    source: AdmissionSource,
}
#[derive(Clone)]
struct AdmissionWitness {
    root: Arc<PermissionController>,
    revision: u64,
    lineage: Vec<(Arc<PermissionController>, PolicySnapshot)>,
}
impl AdmittedInvocation {
    /// The sealed resolver is the sole producer of this non-serializable witness.
    /// Its private fields prevent arbitrary callers from authorizing rewritten input.
    pub(crate) fn certify_resolution(
        &self,
        context: &ToolContext,
        resolved: &crate::runtime::tool::secret::ResolvedArguments,
    ) -> Result<(), PermissionError> {
        self.validate(context, None)?;
        if !resolved.belongs_to(self) {
            return Err(PermissionError::ProofMismatch("resolver approval differs"));
        }
        self.witness
            .root
            .ensure_witness(self.witness.revision, &self.witness.lineage)?;
        self.dispatch_state
            .compare_exchange(
                0,
                1,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .map_err(|_| PermissionError::AlreadyDispatched)?;
        Ok(())
    }
    pub(crate) fn begin_dispatch(
        &self,
        context: &ToolContext,
        component: Option<&str>,
    ) -> Result<(), PermissionError> {
        self.validate(context, component)?;
        let state = self
            .dispatch_state
            .load(std::sync::atomic::Ordering::Acquire);
        if state >= 2 {
            return Err(PermissionError::AlreadyDispatched);
        }
        if state == 1 && !context.has_resolution_for(self) {
            return Err(PermissionError::ProofMismatch(
                "resolved argument witness required",
            ));
        }
        self.witness
            .root
            .ensure_witness(self.witness.revision, &self.witness.lineage)?;
        for interaction in &self.interactions {
            interaction.validate_dispatch()?;
        }
        self.dispatch_state
            .compare_exchange(
                state,
                state + 2,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .map_err(|_| PermissionError::AlreadyDispatched)?;
        let grants = std::mem::take(
            &mut *self
                .grants
                .lock()
                .map_err(|_| PermissionError::Unavailable)?,
        );
        for grant in grants {
            grant.dispatch();
        }
        Ok(())
    }
    pub(crate) fn original_arguments(&self) -> &serde_json::Value {
        &self.arguments
    }
    pub(crate) fn admitted_revision(&self) -> u64 {
        self.witness.revision
    }
    pub(crate) fn validate_arguments(
        &self,
        arguments: &serde_json::Value,
    ) -> Result<(), PermissionError> {
        if self
            .dispatch_state
            .load(std::sync::atomic::Ordering::Acquire)
            & 1
            != 0
        {
            return Err(PermissionError::ProofMismatch(
                "resolved argument witness required",
            ));
        }
        if &self.arguments != arguments {
            return Err(PermissionError::ProofMismatch("original arguments differ"));
        }
        Ok(())
    }
    pub(crate) fn derive_subordinate(
        &self,
        parent: &ToolContext,
        sub_id: crate::runtime::execution::ExecutionId,
        sub_cancel: CancellationToken,
    ) -> Result<Arc<AdmittedInvocation>, PermissionError> {
        self.validate(parent, None)?;
        if self.execution_id.is_none() {
            return Err(PermissionError::ProofMismatch(
                "subordinate execution requires an admitted parent execution",
            ));
        }
        Ok(Arc::new(AdmittedInvocation {
            dispatch_state: std::sync::atomic::AtomicU8::new(2),
            processes: self.processes.clone(),
            state: self.state.clone(),
            agent: self.agent.clone(),
            mode: self.mode.clone(),
            session_id: self.session_id.clone(),
            call_id: self.call_id.clone(),
            execution_id: Some(sub_id),
            subject: self.subject.clone(),
            tool: self.tool.clone(),
            component: self.component.clone(),
            arguments: self.arguments.clone(),
            file_version_policy_arguments: self.file_version_policy_arguments.clone(),
            cancellation: sub_cancel,
            grants: std::sync::Mutex::new(Vec::new()),
            interactions: Vec::new(),
            witness: self.witness.clone(),
            subordinate: true,
            owners: Vec::new(),
            confirmation_cache: std::sync::Mutex::new(std::collections::BTreeMap::new()),
        }))
    }
    pub(crate) async fn confirm_conditional(
        &self,
        claim: &str,
        reason: &str,
        cancel: &CancellationToken,
    ) -> Result<bool, PermissionError> {
        if claim.trim().is_empty() || claim.len() > 128 || claim.chars().any(char::is_control) {
            return Err(PermissionError::InvalidConfiguration(
                "conditional confirmation claim must be 1..=128 non-control UTF-8 bytes".into(),
            ));
        }
        if reason.trim().is_empty() || reason.len() > 1024 || reason.chars().any(char::is_control) {
            return Err(PermissionError::InvalidConfiguration(
                "conditional confirmation reason must be 1..=1024 non-control UTF-8 bytes".into(),
            ));
        }
        if self.subordinate {
            return Err(PermissionError::Denied);
        }
        if self.cancellation.is_cancelled() || cancel.is_cancelled() {
            return Err(PermissionError::Cancelled);
        }
        self.witness
            .root
            .ensure_witness(self.witness.revision, &self.witness.lineage)?;
        let key = (claim.to_owned(), reason.to_owned());
        if let Some(&cached) = self
            .confirmation_cache
            .lock()
            .map_err(|_| PermissionError::Unavailable)?
            .get(&key)
        {
            return Ok(cached);
        }
        let eligible: Vec<&OwnerAdmission> = self
            .owners
            .iter()
            .rev()
            .filter(|entry| {
                entry.source == AdmissionSource::ConditionalBranch && entry.action == Action::Allow
            })
            .collect();
        if eligible.is_empty() {
            self.confirmation_cache
                .lock()
                .map_err(|_| PermissionError::Unavailable)?
                .insert(key, true);
            return Ok(true);
        }
        let confirmation = Some(ConditionalConfirmationContext {
            claim: claim.to_owned(),
            reason: reason.to_owned(),
        });
        for entry in eligible {
            if self.cancellation.is_cancelled() || cancel.is_cancelled() {
                return Err(PermissionError::Cancelled);
            }
            let request = PermissionRequest {
                subject: self.subject.clone(),
                session_id: self.session_id.clone(),
                call_id: self.call_id.clone(),
                agent: entry.snapshot.config.agent.clone(),
                mode: entry.snapshot.config.mode.clone(),
                tool: self.tool.clone(),
                arguments: self.arguments.clone(),
                revision: entry.snapshot.revision,
                confirmation: confirmation.clone(),
            };
            let approved = entry
                .owner
                .resolve_conditional_confirmation(
                    &entry.snapshot,
                    &request,
                    &self.witness.root,
                    self.witness.revision,
                    &self.witness.lineage,
                    &self.cancellation,
                    cancel,
                )
                .await?;
            if !approved {
                self.confirmation_cache
                    .lock()
                    .map_err(|_| PermissionError::Unavailable)?
                    .insert(key, false);
                return Ok(false);
            }
        }
        self.witness
            .root
            .ensure_witness(self.witness.revision, &self.witness.lineage)?;
        self.confirmation_cache
            .lock()
            .map_err(|_| PermissionError::Unavailable)?
            .insert(key, true);
        Ok(true)
    }
    pub(crate) fn validate(
        &self,
        context: &ToolContext,
        component: Option<&str>,
    ) -> Result<(), PermissionError> {
        if self.cancellation.is_cancelled() || context.cancellation.is_cancelled() {
            return Err(PermissionError::Cancelled);
        }
        if context.execution_progress.as_ref().is_some_and(|progress| {
            self.execution_id
                .is_none_or(|id| !progress.belongs_to(&self.state.executions(), id))
        }) {
            return Err(PermissionError::ProofMismatch(
                "execution progress owner or identity differs",
            ));
        }
        let mismatch = if !Arc::ptr_eq(&self.processes, &context.processes) {
            Some("process owner differs")
        } else if !self.state.same_owner(&context.state) {
            Some("state owner differs")
        } else if self.agent != context.agent {
            Some("agent identity differs")
        } else if self.mode != context.mode {
            Some("mode identity differs")
        } else if self.session_id != context.session_id {
            Some("session identity differs")
        } else if self.call_id != context.call_id {
            Some("call identity differs")
        } else if self.execution_id != context.execution_id {
            Some("execution identity differs")
        } else if self.subject != context.subject {
            Some("invocation subject differs")
        } else if self.tool != context.tool {
            Some("tool identity differs")
        } else if !match (
            &self.file_version_policy_arguments,
            &context.file_version_policy_arguments,
        ) {
            (None, None) => true,
            (Some(expected), Some(actual)) => Arc::ptr_eq(expected, actual),
            _ => false,
        } {
            Some("file version admission witness differs")
        } else if component.is_some_and(|actual| self.component.as_deref() != Some(actual)) {
            Some("component identity differs")
        } else {
            None
        };
        if let Some(reason) = mismatch {
            return Err(PermissionError::ProofMismatch(reason));
        }
        Ok(())
    }
}

impl PermissionController {
    /// Capture each owner once. The local snapshot may be a hypothetical mode for
    /// inventory; ancestors always retain their own actual agent/mode.
    pub(crate) fn compiled_chain(
        &self,
        local: &PolicySnapshot,
        tool: &str,
    ) -> Result<(CompiledToolPolicy, Vec<serde_json::Value>), PermissionError> {
        let lineage = self.lineage()?;
        let compiled = Self::compile_witness(local, &lineage, tool)?;
        let owners = std::iter::once(self.provenance(local))
            .chain(
                lineage
                    .iter()
                    .map(|(owner, snapshot)| owner.provenance(snapshot)),
            )
            .map(|owner| serde_json::to_value(owner).map_err(configuration))
            .collect::<Result<_, _>>()?;
        self.ensure_witness(local.revision, &lineage)?;
        Ok((compiled, owners))
    }

    /// Pure compilation from one captured chain; the reader validates the chain
    /// before and after projecting its entire observation, rather than per row.
    pub(crate) fn compile_witness(
        local: &PolicySnapshot,
        lineage: &[(Arc<PermissionController>, PolicySnapshot)],
        tool: &str,
    ) -> Result<CompiledToolPolicy, PermissionError> {
        let policies = std::iter::once(local)
            .chain(lineage.iter().map(|(_, snapshot)| snapshot))
            .map(|snapshot| compile(snapshot, tool).map_err(configuration))
            .collect::<Result<Vec<_>, _>>()?;
        combine(policies).map_err(configuration)
    }

    pub(crate) fn provenance(&self, snapshot: &PolicySnapshot) -> super::PermissionOwner {
        super::PermissionOwner {
            controller: self.identity,
            revision: snapshot.revision,
            agent: snapshot.config.agent.clone(),
            mode: snapshot.config.mode.clone(),
        }
    }

    pub(crate) fn ancestor_witness(
        lineage: &[(Arc<PermissionController>, PolicySnapshot)],
    ) -> String {
        use sha2::{Digest, Sha256};
        let mut digest = Sha256::new();
        for (owner, snapshot) in lineage {
            digest.update(owner.identity.to_be_bytes());
            digest.update(snapshot.revision.to_be_bytes());
        }
        format!("{:x}", digest.finalize())
    }

    pub(crate) fn ensure_witness(
        &self,
        revision: u64,
        expected: &[(Arc<PermissionController>, PolicySnapshot)],
    ) -> Result<(), PermissionError> {
        if self
            .grant_faulted
            .load(std::sync::atomic::Ordering::Acquire)
            || expected.iter().any(|(owner, _)| {
                owner
                    .grant_faulted
                    .load(std::sync::atomic::Ordering::Acquire)
            })
        {
            return Err(PermissionError::PersistenceUncertain(
                "controller lineage requires recovery after an unacknowledged policy write".into(),
            ));
        }
        let local = self
            .policy
            .read()
            .map_err(|_| PermissionError::StalePolicy)?;
        let edge = self
            .parent
            .read()
            .map_err(|_| PermissionError::StalePolicy)?;
        let mut policies = Vec::with_capacity(expected.len());
        let mut edges = Vec::with_capacity(expected.len());
        for (owner, _) in expected {
            policies.push(
                owner
                    .policy
                    .read()
                    .map_err(|_| PermissionError::StalePolicy)?,
            );
            edges.push(
                owner
                    .parent
                    .read()
                    .map_err(|_| PermissionError::StalePolicy)?,
            );
        }
        let mut actual = edge.as_ref();
        if local.revision != revision {
            return Err(PermissionError::StalePolicy);
        }
        for (index, (owner, snapshot)) in expected.iter().enumerate() {
            if actual.is_none_or(|current| !Arc::ptr_eq(current, owner))
                || policies[index].revision != snapshot.revision
            {
                return Err(PermissionError::StalePolicy);
            }
            actual = edges[index].as_ref();
        }
        if actual.is_some() {
            return Err(PermissionError::StalePolicy);
        }
        Ok(())
    }

    /// Only registry/lifecycle admission owners call this method. No proof is
    /// issued until all deterministic denies and all owner approvals settle under
    /// one complete witness. Retry discards every stale approval before effects.
    pub(crate) async fn admit(
        self: &Arc<Self>,
        request: &PermissionRequest,
        invocation: &ToolContext,
        issuer: &crate::context::Content,
        component: Option<String>,
    ) -> Result<Arc<AdmittedInvocation>, PermissionError> {
        if request.session_id != invocation.session_id
            || request.call_id != invocation.call_id
            || request.subject != invocation.subject
            || request.tool != invocation.tool
            || request.call_id.is_empty()
        {
            return Err(PermissionError::InvalidConfiguration(
                "invocation admission identity mismatch".into(),
            ));
        }
        let execution_id = invocation.execution_id.ok_or_else(|| {
            PermissionError::InvalidConfiguration(
                "invocation admission requires a reserved execution identity".into(),
            )
        })?;
        for _ in 0..3 {
            match self.admit_once(request, invocation, issuer).await {
                Err(PermissionError::StalePolicy) => continue,
                Err(error) => return Err(error),
                Ok((grants, interactions, witness, owners)) => {
                    if invocation.cancellation.is_cancelled() {
                        return Err(PermissionError::Cancelled);
                    }
                    if !invocation
                        .state
                        .executions()
                        .claim_admission(execution_id)
                        .map_err(configuration)?
                    {
                        return Err(PermissionError::AlreadyDispatched);
                    }
                    return Ok(Arc::new(AdmittedInvocation {
                        dispatch_state: std::sync::atomic::AtomicU8::new(0),
                        processes: invocation.processes.clone(),
                        state: invocation.state.clone(),
                        agent: invocation.agent.clone(),
                        mode: invocation.mode.clone(),
                        session_id: invocation.session_id.clone(),
                        call_id: invocation.call_id.clone(),
                        execution_id: invocation.execution_id,
                        subject: invocation.subject.clone(),
                        tool: invocation.tool.clone(),
                        component,
                        arguments: request.arguments.clone(),
                        file_version_policy_arguments: invocation
                            .file_version_policy_arguments
                            .clone(),
                        cancellation: invocation.cancellation.clone(),
                        grants: std::sync::Mutex::new(grants),
                        interactions,
                        witness,
                        subordinate: false,
                        owners,
                        confirmation_cache: std::sync::Mutex::new(
                            std::collections::BTreeMap::new(),
                        ),
                    }));
                }
            }
        }
        Err(PermissionError::StalePolicy)
    }

    /// Admit an internal Agent lifecycle hook invocation without triggering tool-level
    /// `Ask` prompts, binding its witness and detached execution identity to the host/project.
    pub(crate) fn admit_lifecycle(
        self: &Arc<Self>,
        invocation: &ToolContext,
        component: String,
    ) -> Result<Arc<AdmittedInvocation>, PermissionError> {
        if !invocation.subject.is_lifecycle()
            || !invocation.tool.is_empty()
            || invocation.call_id.is_empty()
        {
            return Err(PermissionError::InvalidConfiguration(
                "lifecycle admission requires an AgentLifecycle subject, empty tool name, and non-empty call_id".into(),
            ));
        }
        let execution_id = invocation.execution_id.ok_or_else(|| {
            PermissionError::InvalidConfiguration(
                "lifecycle admission requires a reserved execution identity".into(),
            )
        })?;
        for _ in 0..3 {
            if invocation.cancellation.is_cancelled() {
                return Err(PermissionError::Cancelled);
            }
            let local = self.snapshot()?;
            let lineage = self.lineage()?;
            match self.ensure_witness(local.revision, &lineage) {
                Err(PermissionError::StalePolicy) => continue,
                Err(error) => return Err(error),
                Ok(()) => {}
            }
            if !invocation
                .state
                .executions()
                .claim_admission(execution_id)
                .map_err(configuration)?
            {
                return Err(PermissionError::AlreadyDispatched);
            }
            return Ok(Arc::new(AdmittedInvocation {
                dispatch_state: std::sync::atomic::AtomicU8::new(0),
                processes: invocation.processes.clone(),
                state: invocation.state.clone(),
                agent: invocation.agent.clone(),
                mode: invocation.mode.clone(),
                session_id: invocation.session_id.clone(),
                call_id: invocation.call_id.clone(),
                execution_id: invocation.execution_id,
                subject: invocation.subject.clone(),
                tool: invocation.tool.clone(),
                component: Some(component),
                arguments: serde_json::Value::Null,
                file_version_policy_arguments: None,
                cancellation: invocation.cancellation.clone(),
                grants: std::sync::Mutex::new(Vec::new()),
                interactions: Vec::new(),
                witness: AdmissionWitness {
                    root: self.clone(),
                    revision: local.revision,
                    lineage,
                },
                subordinate: false,
                owners: Vec::new(),
                confirmation_cache: std::sync::Mutex::new(std::collections::BTreeMap::new()),
            }));
        }
        Err(PermissionError::StalePolicy)
    }

    async fn admit_once(
        self: &Arc<Self>,
        request: &PermissionRequest,
        invocation: &ToolContext,
        issuer: &crate::context::Content,
    ) -> Result<
        (
            Vec<super::grants::StagedGrant>,
            Vec<Arc<dyn PermissionInteraction>>,
            AdmissionWitness,
            Vec<OwnerAdmission>,
        ),
        PermissionError,
    > {
        let cancellation = &invocation.cancellation;
        if cancellation.is_cancelled() {
            return Err(PermissionError::Cancelled);
        }
        let local = self.snapshot()?;
        let lineage = self.lineage()?;
        let mut chain = vec![(self.clone(), &local)];
        chain.extend(
            lineage
                .iter()
                .map(|(owner, policy)| (owner.clone(), policy)),
        );
        // Preserve owner order even when all members are Static. Each Ask belongs
        // to that owner, and matcher work is bounded across the complete chain.
        let (mut actions, mut sources) = if request.subject.is_tool() {
            let policies = chain
                .iter()
                .map(|(_, snapshot)| compile(snapshot, &request.tool).map_err(configuration))
                .collect::<Result<Vec<_>, _>>()?;
            let evaluations = microcrab_permission::evaluate_compiled_members_detailed(
                &CompiledToolPolicy::AllOf { policies },
                invocation
                    .file_version_policy_arguments
                    .as_deref()
                    .unwrap_or(&request.arguments),
            )
            .map_err(configuration)?;
            let mut actions = Vec::with_capacity(evaluations.len());
            let mut sources = Vec::with_capacity(evaluations.len());
            for eval in evaluations {
                actions.push(eval.action);
                sources.push(match eval.match_source {
                    microcrab_permission::MatchSource::Static => AdmissionSource::Static,
                    microcrab_permission::MatchSource::ConditionalBranch => {
                        AdmissionSource::ConditionalBranch
                    }
                });
            }
            (actions, sources)
        } else {
            let actions: Vec<Action> = chain
                .iter()
                .map(|(_, snapshot)| snapshot.config.initialization)
                .collect();
            let sources = vec![AdmissionSource::Static; actions.len()];
            (actions, sources)
        };
        if request.subject.is_tool()
            && (request.tool == "escalate"
                || (request.tool == "send_message"
                    && request
                        .arguments
                        .get("intent")
                        .and_then(serde_json::Value::as_str)
                        == Some("send"))
                || (request.tool == "delegate"
                    && request
                        .arguments
                        .get("auto_allow")
                        .and_then(serde_json::Value::as_array)
                        .is_some_and(|rules| !rules.is_empty())))
            && let Some(action) = actions.first_mut()
        {
            *action = action.strictest(Action::Ask);
        }
        self.ensure_witness(local.revision, &lineage)?;
        if let Some(((owner, snapshot), _)) = chain
            .iter()
            .zip(&actions)
            .find(|(_, action)| **action == Action::Deny)
        {
            return Err(PermissionError::PolicyDenied {
                controller: owner.identity,
                revision: snapshot.revision,
                reason: format!(
                    "{} policy for agent {:?}, mode {:?}, tool {:?} resolved Deny",
                    if request.subject.is_tool() {
                        "compiled tool"
                    } else {
                        "initialization"
                    },
                    snapshot.config.agent,
                    snapshot.config.mode,
                    request.tool
                ),
            });
        }
        let eval_args = invocation
            .file_version_policy_arguments
            .as_deref()
            .unwrap_or(&request.arguments);
        if request.subject.is_tool()
            && !lineage.is_empty()
            && request.tool != "escalate"
            && actions.iter().take(2).any(|action| *action == Action::Ask)
        {
            let child_project = self.project_id();
            let parent_match = lineage.first();
            let mut granted = false;
            for grant in self.delegated_grants()? {
                if !grant.revoked
                    && grant.child_session_id == request.session_id
                    && grant.target_agent == local.config.agent
                    && grant.target_mode == local.config.mode
                    && grant.project_id == child_project
                    && parent_match.is_some_and(|(parent, p_snap)| {
                        grant.parent_controller_id == parent.identity
                            && grant.parent_revision == p_snap.revision
                    })
                    && evaluate_delegated_rules(&grant.rules, &request.tool, eval_args)
                        .map_err(configuration)?
                {
                    granted = true;
                    break;
                }
            }
            if granted
                && microcrab_permission::matching_override(&local.config, &request.tool, eval_args)
                    .map_err(configuration)? != Some(Action::Ask)
            {
                for (action, source) in actions.iter_mut().zip(sources.iter_mut()).take(2) {
                    if *action == Action::Ask {
                        *action = Action::Allow;
                        *source = AdmissionSource::DelegatedGrant;
                    }
                }
            }
        }
        let mut grants = Vec::new();
        let mut interactions = Vec::new();
        let mut owners = Vec::with_capacity(chain.len());
        for (((owner, snapshot), action), source) in chain.into_iter().zip(actions).zip(sources) {
            if action == Action::Ask {
                let mut owned = request.clone();
                owned.revision = snapshot.revision;
                owned.agent = snapshot.config.agent.clone();
                owned.mode = snapshot.config.mode.clone();
                let resolution = owner.resolve_ask(
                    snapshot,
                    &owned,
                    invocation.tool_description.as_deref(),
                    &invocation.state,
                    issuer,
                    cancellation,
                );
                tokio::pin!(resolution);
                let result = loop {
                    tokio::select! { biased;
                        _ = cancellation.cancelled() => return Err(PermissionError::Cancelled),
                        change = self.lineage_changed(local.revision,&lineage) => {change?;self.ensure_witness(local.revision,&lineage)?;},
                        result = &mut resolution => break result,
                    }
                };
                // A stale Deny or unavailable result also belongs to the old
                // witness. Discard it before interpreting that result.
                self.ensure_witness(local.revision, &lineage)?;
                let (action, grant, interaction, denial) = result?;
                if let Some(interaction) = interaction {
                    interactions.push(interaction);
                }
                if action != Action::Allow {
                    let denial = denial.unwrap_or_else(super::interaction::Denial::invalid_reply);
                    return Err(PermissionError::SettledDenied {
                        controller: owner.identity,
                        revision: snapshot.revision,
                        source_kind: denial.source,
                        reason: denial.reason,
                        user_reason: denial.user_reason,
                    });
                }
                owners.push(OwnerAdmission {
                    owner: owner.clone(),
                    snapshot: snapshot.clone(),
                    action: Action::Allow,
                    source: AdmissionSource::ResolvedAsk,
                });
                // Exact predicates saw the canonical version, but this Ask/review
                // presented authored references. Never promote that view to a reusable grant.
                if let Some(grant) = grant
                    && invocation.file_version_policy_arguments.is_none()
                {
                    grants.push(super::grants::StagedGrant {
                        owner: owner.clone(),
                        expected: snapshot.clone(),
                        request: owned.clone(),
                        grant,
                        root: self.clone(),
                        root_revision: local.revision,
                        lineage: lineage.clone(),
                        cancellation: cancellation.clone(),
                        terminal: invocation
                            .state
                            .executions()
                            .observe_terminal(
                                invocation
                                    .execution_id
                                    .ok_or(PermissionError::Unavailable)?,
                            )
                            .map_err(configuration)?,
                    });
                }
            } else {
                owners.push(OwnerAdmission {
                    owner,
                    snapshot: snapshot.clone(),
                    action,
                    source,
                });
            }
        }
        if cancellation.is_cancelled() {
            return Err(PermissionError::Cancelled);
        }
        self.ensure_witness(local.revision, &lineage)?;
        Ok((
            grants,
            interactions,
            AdmissionWitness {
                root: self.clone(),
                revision: local.revision,
                lineage,
            },
            owners,
        ))
    }
}
fn configuration(error: impl std::fmt::Display) -> PermissionError {
    PermissionError::InvalidConfiguration(error.to_string())
}
