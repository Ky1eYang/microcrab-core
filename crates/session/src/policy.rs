//! Runtime-owned policy publication and object-safe policy/interaction ports.
mod admission;
mod interaction;
pub use admission::AdmittedInvocation;
pub use interaction::{AskAttribution, PermissionInteraction};
mod list;
mod profiles;
mod projection;
pub(crate) use list::ListBudget;
pub use list::{
    CurrentPermissionList, CurrentToolPermission,
    PermissionInventory, PermissionInventoryMode, PermissionInventoryRule, PermissionInventoryTool,
    PermissionList, PermissionListError, PermissionListView, PermissionOwner,
};
#[cfg(test)]
mod tests;
use async_trait::async_trait;
pub use microcrab_permission::*;
pub(crate) use projection::PermissionObservation;
use std::sync::{Arc, RwLock};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, thiserror::Error)]
pub enum PermissionError {
    #[error("invalid permission configuration: {0}")]
    InvalidConfiguration(String),
    #[error("permission interaction is unavailable")]
    Unavailable,
    #[error("permission review failed")]
    Review,
    #[error("permission operation cancelled")]
    Cancelled,
    #[error("permission deadline exceeded")]
    Deadline,
    #[error("permission policy changed")]
    StalePolicy,
    #[error("permission denied by controller {controller} revision {revision}: {reason}")]
    PolicyDenied {
        controller: u64,
        revision: u64,
        reason: String,
    },
    #[error("permission denied by controller {controller} revision {revision}: {}", reason.as_str())]
    SettledDenied {
        controller: u64,
        revision: u64,
        source_kind: crate::observation::diagnostics::PermissionDecisionSource,
        reason: crate::observation::diagnostics::SafeDiagnosticReason,
        user_reason: Option<crate::observation::diagnostics::SafeDiagnosticReason>,
    },
    #[error("admitted invocation has already entered tool execution")]
    AlreadyDispatched,
    #[error("invocation admission proof mismatch: {0}")]
    ProofMismatch(&'static str),
    #[error("permission policy persistence outcome is uncertain: {0}")]
    PersistenceUncertain(String),
    #[error("permission denied")]
    Denied,
}

impl PermissionError {
    pub(crate) fn into_runtime_error(self) -> crate::Error {
        use crate::observation::diagnostics::{
            DiagnosticCode, DiagnosticLayer, DiagnosticPhase, SafeDiagnosticReason, ToolDiagnostic,
        };
        match self {
            Self::SettledDenied { source_kind, reason, user_reason, .. } => {
                use crate::observation::diagnostics::EffectKnowledge;
                let mut diagnostic = ToolDiagnostic::new(
                    DiagnosticCode::PermissionDenied,
                    DiagnosticLayer::Runtime,
                    DiagnosticPhase::Authorization,
                );
                diagnostic.reason = Some(reason);
                diagnostic.user_reason = user_reason;
                diagnostic.decision_source = Some(source_kind);
                diagnostic.effects = EffectKnowledge::NotStarted;
                crate::Error::diagnostic(diagnostic)
            }
            Self::Denied
            | Self::PolicyDenied { .. }
            | Self::AlreadyDispatched
            | Self::ProofMismatch(_) => {
                let mut diagnostic = ToolDiagnostic::new(
                    DiagnosticCode::PermissionDenied,
                    DiagnosticLayer::Runtime,
                    DiagnosticPhase::Authorization,
                );
                diagnostic.reason = Some(SafeDiagnosticReason::new(&self.to_string()));
                crate::Error::diagnostic(diagnostic)
            }
            Self::Cancelled => crate::Error::Cancelled,
            other => crate::Error::config_with_private(other.public_reason(), other.to_string()),
        }
    }
    pub fn public_reason(&self) -> &'static str {
        match self {
            Self::InvalidConfiguration(_) => "permission configuration is invalid",
            Self::Unavailable => "permission interaction is unavailable",
            Self::PersistenceUncertain(_) => {
                "permission policy persistence outcome is uncertain; Session requires recovery"
            }
            Self::Review => "permission review failed",
            Self::Cancelled => "permission operation cancelled",
            Self::Deadline => "permission deadline exceeded",
            Self::AlreadyDispatched => "admitted invocation has already entered tool execution",
            Self::StalePolicy => "permission policy changed",
            Self::ProofMismatch(reason) => reason,
            Self::Denied | Self::PolicyDenied { .. } | Self::SettledDenied { .. } => "permission denied by Session policy",
        }
    }
}

/// Compatibility interaction port. Runtime resolves shared declarative rules;
/// custom evaluate implementations cannot grant unknown tools or override layers.
#[async_trait]
pub trait SessionPermission: Send + Sync {
    /// One-time native assembly compatibility. These are explicit user grants,
    /// not asynchronous evaluation fallback and never guest-owned configuration.
    fn initial_overrides(&self) -> Vec<Permission> {
        Vec::new()
    }
    async fn evaluate(
        &self,
        policy: &PolicySnapshot,
        request: &PermissionRequest,
    ) -> Result<Decision, PermissionError>;
    /// Retained for source compatibility; all model hints now use Runtime's
    /// declarative resolver without calling this adapter or interaction methods.
    fn declarative_policy(&self) -> bool {
        false
    }
    fn features(&self) -> PermissionFeatures {
        PermissionFeatures::default()
    }
    /// Present this invocation to the approving owner. For protected operations
    /// arguments are a safe preview, not the internal value used for matching
    /// rules, issuing admission proof, or validating future-grant proposals.
    async fn open_interaction(
        &self,
        _: &PermissionRequest,
        _: &AskAttribution,
    ) -> Result<Option<Arc<dyn PermissionInteraction>>, PermissionError> {
        Ok(None)
    }
    async fn ask(&self, _: &PermissionRequest) -> Result<AskReply, PermissionError> {
        Err(PermissionError::Unavailable)
    }
}

#[derive(Clone)]
struct ReviewServices {
    evaluator: Arc<dyn crate::runtime::subagents::ActionReviewEvaluator>,
    prompt_config: crate::context::system::PromptConfig,
}

/// Serializes policy mutation reservations across concurrent writers. No lock spans Journal I/O.
pub(crate) struct ReservedPolicy {
    controller: Arc<PermissionController>,
    next: PolicySnapshot,
}

impl Drop for ReservedPolicy {
    fn drop(&mut self) {
        self.controller
            .policy_reserved
            .store(false, std::sync::atomic::Ordering::Release);
    }
}

impl ReservedPolicy {
    pub(crate) fn publish_tools(
        self,
        tools: Vec<(String, crate::runtime::tool::ToolOrigin)>,
        provider: Vec<Permission>,
        publish_registry: impl FnOnce(),
    ) {
        let controller = self.controller.clone();
        self.publish(|| {
            *controller.tools.write().unwrap_or_else(|e| e.into_inner()) = tools;
            *controller.provider_defaults.write().unwrap_or_else(|e| e.into_inner()) = provider;
            publish_registry();
        });
    }

    pub(crate) fn publish(self, publish_state: impl FnOnce()) {
        let mut policy = self.controller.policy.write().unwrap_or_else(|e| e.into_inner());
        *policy = self.next.clone();
        publish_state();
        self.controller.changed.send_replace(());
    }
}

/// One controller belongs to one Runtime/Session. Children retain a live parent ceiling.
pub struct PermissionController {
    identity: u64,
    policy: RwLock<PolicySnapshot>,
    tools: RwLock<Vec<(String, crate::runtime::tool::ToolOrigin)>>,
    provider_defaults: RwLock<Vec<Permission>>,
    parent: RwLock<Option<Arc<PermissionController>>>,
    adapter: Arc<dyn SessionPermission>,
    services: RwLock<Option<ReviewServices>>,
    session_id: RwLock<Option<String>>,
    project_id: RwLock<Option<String>>,
    delegated_grants: RwLock<Vec<DelegatedGrant>>,
    session_closed: RwLock<Option<Arc<std::sync::atomic::AtomicBool>>>,
    policy_reserved: std::sync::atomic::AtomicBool,
    changed: tokio::sync::watch::Sender<()>,
    lifetime: RwLock<CancellationToken>,
}
impl PermissionController {
    pub fn bind_session_id(&self, id: &str) -> Result<(), PermissionError> {
        if id.is_empty() || id.len() > 256 {
            return Err(PermissionError::InvalidConfiguration(
                "invalid permission owning Session identity".into(),
            ));
        }
        let mut slot = self
            .session_id
            .write()
            .map_err(|_| PermissionError::Unavailable)?;
        if slot.as_deref().is_some_and(|current| current != id) {
            return Err(PermissionError::InvalidConfiguration(
                "controller already belongs to another Session".into(),
            ));
        }
        *slot = Some(id.into());
        Ok(())
    }
    pub(crate) fn bind_closed(
        &self,
        closed: Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<(), PermissionError> {
        *self
            .session_closed
            .write()
            .map_err(|_| PermissionError::Unavailable)? = Some(closed);
        Ok(())
    }
    pub(crate) fn close_interactions(&self) {
        if let Ok(lifetime) = self.lifetime.read() {
            lifetime.cancel();
        }
    }
    pub(crate) fn bind_lifetime(&self, lifetime: CancellationToken) -> Result<(), PermissionError> {
        *self
            .lifetime
            .write()
            .map_err(|_| PermissionError::Unavailable)? = lifetime;
        Ok(())
    }
    pub(super) async fn lineage_changed(
        &self,
        revision: u64,
        lineage: &[(Arc<PermissionController>, PolicySnapshot)],
    ) -> Result<(), PermissionError> {
        let mut receivers = vec![self.changed.subscribe()];
        receivers.extend(lineage.iter().map(|(owner, _)| owner.changed.subscribe()));
        self.ensure_witness(revision, lineage)?;
        let waits = receivers
            .into_iter()
            .map(|mut receiver| {
                Box::pin(async move {
                    let _ = receiver.changed().await;
                })
            })
            .collect::<Vec<_>>();
        let _ = futures_util::future::select_all(waits).await;
        Ok(())
    }
    pub(super) fn owning_session_id(&self) -> Result<String, PermissionError> {
        self.session_id
            .read()
            .map_err(|_| PermissionError::Unavailable)?
            .clone()
            .ok_or(PermissionError::Unavailable)
    }
    pub(super) fn ensure_not_reserved(&self) -> Result<(), PermissionError> {
        if self
            .policy_reserved
            .load(std::sync::atomic::Ordering::Acquire)
        {
            Err(PermissionError::StalePolicy)
        } else {
            Ok(())
        }
    }
    #[cfg(test)]
    pub(crate) fn compiled_inventory(
        &self,
        snapshot: &PolicySnapshot,
        tools: &[(String, crate::runtime::tool::ToolOrigin)],
    ) -> Result<serde_json::Value, PermissionError> {
        projection::project_tools(self, snapshot, tools)
    }
    #[cfg(test)]
    pub(crate) fn observe(
        self: &Arc<Self>,
        tools: Vec<(String, crate::runtime::tool::ToolOrigin)>,
    ) -> PermissionObservation {
        PermissionObservation::new(self, tools)
    }

    pub fn new(adapter: Arc<dyn SessionPermission>) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        Self {
            identity: NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            policy: RwLock::new(PolicySnapshot {
                revision: 1,
                config: PermissionConfig::default(),
            }),
            tools: RwLock::new(Vec::new()),
            provider_defaults: RwLock::new(Vec::new()),
            parent: RwLock::new(None),
            adapter,
            services: RwLock::new(None),
            session_id: RwLock::new(None),
            project_id: RwLock::new(None),
            delegated_grants: RwLock::new(Vec::new()),
            session_closed: RwLock::new(None),
            policy_reserved: std::sync::atomic::AtomicBool::new(false),
            changed: tokio::sync::watch::channel(()).0,
            lifetime: RwLock::new(CancellationToken::new()),
        }
    }
    pub(crate) fn tool_config(
        &self,
        tools: &[(String, crate::runtime::tool::ToolOrigin)],
        provider: &[Permission],
        guest: &[Permission],
    ) -> Result<PolicySnapshot, PermissionError> {
        let current = self.snapshot()?;
        self.tool_config_for_mode(
            tools,
            provider,
            guest,
            &current.config.agent,
            &current.config.mode,
        )
    }
    pub(crate) fn inventory_mode(
        &self,
        tools: &[(String, crate::runtime::tool::ToolOrigin)],
        guest: &[Permission],
        agent: &str,
        mode: &str,
    ) -> Result<PolicySnapshot, PermissionError> {
        let provider = self
            .provider_defaults
            .read()
            .map_err(|_| PermissionError::Denied)?
            .clone();
        self.tool_config_for_mode(tools, &provider, guest, agent, mode)
    }
    pub(crate) fn tool_config_for_mode(
        &self,
        tools: &[(String, crate::runtime::tool::ToolOrigin)],
        provider: &[Permission],
        guest: &[Permission],
        agent: &str,
        mode: &str,
    ) -> Result<PolicySnapshot, PermissionError> {
        let mut snapshot = self.snapshot()?;
        snapshot.config.agent = agent.into();
        snapshot.config.mode = mode.into();
        snapshot.config.provider_defaults = provider.to_vec();
        snapshot
            .config
            .provider_defaults
            .extend(profiles::guest(tools, guest));
        snapshot.config.defaults =
            profiles::native(tools, &snapshot.config.agent, &snapshot.config.mode);
        validate(&snapshot.config)
            .map_err(|error| PermissionError::InvalidConfiguration(error.to_string()))?;
        Ok(snapshot)
    }
    pub(crate) fn publish_tools(
        &self,
        tools: Vec<(String, crate::runtime::tool::ToolOrigin)>,
        provider: Vec<Permission>,
        snapshot: PolicySnapshot,
    ) -> Result<(), PermissionError> {
        validate(&snapshot.config)
            .map_err(|error| PermissionError::InvalidConfiguration(error.to_string()))?;
        let mut policy = self.policy.write().map_err(|_| PermissionError::Denied)?;
        self.ensure_not_reserved()?;
        let mut registered = self.tools.write().map_err(|_| PermissionError::Denied)?;
        let mut defaults = self
            .provider_defaults
            .write()
            .map_err(|_| PermissionError::Denied)?;
        if policy.revision != snapshot.revision {
            return Err(PermissionError::StalePolicy);
        }
        let revision = policy
            .revision
            .checked_add(1)
            .ok_or_else(|| PermissionError::InvalidConfiguration("revision exhausted".into()))?;
        *policy = PolicySnapshot {
            revision,
            config: snapshot.config,
        };
        *registered = tools;
        *defaults = provider;
        self.changed.send_replace(());
        Ok(())
    }
    pub(crate) fn configure_tools(
        &self,
        tools: Vec<(String, crate::runtime::tool::ToolOrigin)>,
        provider: Vec<Permission>,
    ) -> Result<(), PermissionError> {
        let snapshot = self.tool_config(&tools, &provider, &[])?;
        self.publish_tools(tools, provider, snapshot)
    }
    pub(crate) fn configure_mode(
        &self,
        agent: &str,
        mode: &str,
        guest: &[Permission],
    ) -> Result<(), PermissionError> {
        self.configure_mode_at(self.snapshot()?.revision, agent, mode, guest)
    }
    pub(crate) fn reserve_creation_mode(
        self: &Arc<Self>,
        expected_revision: u64,
        agent: &str,
        mode: &str,
        guest: &[Permission],
    ) -> Result<ReservedPolicy, PermissionError> {
        let tools = self.tools.read().map_err(|_| PermissionError::Denied)?.clone();
        let next = self.inventory_mode(&tools, guest, agent, mode)?;
        self.reserve_policy(expected_revision, next)
    }

    pub(crate) fn reserve_tools(
        self: &Arc<Self>,
        tools: &[(String, crate::runtime::tool::ToolOrigin)],
        provider: &[Permission],
        guest: &[Permission],
        selected_mode: Option<&str>,
    ) -> Result<ReservedPolicy, PermissionError> {
        let current = self.snapshot()?;
        if selected_mode.is_some_and(|mode| mode != current.config.mode) {
            return Err(PermissionError::StalePolicy);
        }
        let next = self.tool_config_for_mode(
            tools, provider, guest, &current.config.agent, &current.config.mode,
        )?;
        self.reserve_policy(current.revision, next)
    }

    fn reserve_policy(
        self: &Arc<Self>,
        expected_revision: u64,
        mut next: PolicySnapshot,
    ) -> Result<ReservedPolicy, PermissionError> {
        let policy = self.policy.write().map_err(|_| PermissionError::Denied)?;
        if next.revision != expected_revision || policy.revision != expected_revision {
            return Err(PermissionError::StalePolicy);
        }
        next.revision = expected_revision.checked_add(1).ok_or_else(|| {
            PermissionError::InvalidConfiguration("revision exhausted".into())
        })?;
        if self
            .policy_reserved
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            return Err(PermissionError::StalePolicy);
        }
        Ok(ReservedPolicy { controller: self.clone(), next })
    }

    pub(crate) fn configure_mode_at(
        &self,
        expected_revision: u64,
        agent: &str,
        mode: &str,
        guest: &[Permission],
    ) -> Result<(), PermissionError> {
        let tools = self
            .tools
            .read()
            .map_err(|_| PermissionError::Denied)?
            .clone();
        let mut snapshot = self.snapshot()?;
        if snapshot.revision != expected_revision {
            return Err(PermissionError::StalePolicy);
        }
        snapshot.config.agent = agent.into();
        snapshot.config.mode = mode.into();
        snapshot.config.provider_defaults = self
            .provider_defaults
            .read()
            .map_err(|_| PermissionError::Denied)?
            .clone();
        snapshot
            .config
            .provider_defaults
            .extend(profiles::guest(&tools, guest));
        snapshot.config.defaults = profiles::native(&tools, agent, mode);
        self.replace(snapshot.revision, snapshot.config)?;
        Ok(())
    }
    pub(crate) fn replace_user(
        &self,
        expected_revision: u64,
        config: PermissionConfig,
    ) -> Result<PolicySnapshot, PermissionError> {
        let current = self.snapshot()?;
        if config.agent != current.config.agent
            || config.mode != current.config.mode
            || config.defaults != current.config.defaults
            || config.provider_defaults != current.config.provider_defaults
        {
            return Err(PermissionError::InvalidConfiguration(
                "native and provider policy is read-only; use Session mode selection".into(),
            ));
        }
        self.replace(expected_revision, config)
    }
    pub(crate) fn bind_decision_evaluator(
        &self,
        evaluator: Arc<dyn crate::runtime::subagents::ActionReviewEvaluator>,
        prompt_config: crate::context::system::PromptConfig,
    ) -> Result<(), PermissionError> {
        *self.services.write().map_err(|_| PermissionError::Review)? = Some(ReviewServices {
            evaluator,
            prompt_config,
        });
        Ok(())
    }
    pub fn identity(&self) -> u64 {
        self.identity
    }
    pub fn bind_project_id(&self, id: Option<&str>) -> Result<(), PermissionError> {
        if let Some(id) = id
            && (id.is_empty() || id.len() > 256)
        {
            return Err(PermissionError::InvalidConfiguration(
                "invalid permission project identity".into(),
            ));
        }
        *self
            .project_id
            .write()
            .map_err(|_| PermissionError::Unavailable)? = id.map(str::to_owned);
        Ok(())
    }
    pub fn project_id(&self) -> Option<String> {
        self.project_id.read().ok().and_then(|p| p.clone())
    }
    pub fn delegated_grants(&self) -> Result<Vec<DelegatedGrant>, PermissionError> {
        self.delegated_grants
            .read()
            .map(|g| g.clone())
            .map_err(|_| PermissionError::Unavailable)
    }
    pub fn install_delegated_grant(&self, grant: DelegatedGrant) -> Result<PolicySnapshot, PermissionError> {
        validate_delegated_grant(&grant)
            .map_err(|e| PermissionError::InvalidConfiguration(e.to_string()))?;
        let mut policy = self
            .policy
            .write()
            .map_err(|_| PermissionError::InvalidConfiguration("policy lock unavailable".into()))?;
        self.ensure_not_reserved()?;
        let mut grants = self
            .delegated_grants
            .write()
            .map_err(|_| PermissionError::Unavailable)?;
        if grants.len() >= 16 && !grants.iter().any(|g| g.grant_id == grant.grant_id) {
            return Err(PermissionError::InvalidConfiguration(
                "delegated grant capacity exceeded".into(),
            ));
        }
        let revision = policy
            .revision
            .checked_add(1)
            .ok_or_else(|| PermissionError::InvalidConfiguration("revision exhausted".into()))?;
        if let Some(existing) = grants.iter_mut().find(|g| g.grant_id == grant.grant_id) {
            *existing = grant;
        } else {
            grants.push(grant);
        }
        policy.revision = revision;
        self.changed.send_replace(());
        Ok(policy.clone())
    }
    pub fn replace_child_policy(
        &self,
        expected_revision: u64,
        overrides: Vec<Permission>,
        revoke_grant_ids: &[String],
    ) -> Result<(PolicySnapshot, Vec<DelegatedGrant>), PermissionError> {
        let mut policy = self
            .policy
            .write()
            .map_err(|_| PermissionError::InvalidConfiguration("policy lock unavailable".into()))?;
        self.ensure_not_reserved()?;
        if policy.revision != expected_revision {
            return Err(PermissionError::StalePolicy);
        }
        let mut next = policy.config.clone();
        next.overrides = overrides;
        validate(&next).map_err(|e| PermissionError::InvalidConfiguration(e.to_string()))?;
        let mut grants = self
            .delegated_grants
            .write()
            .map_err(|_| PermissionError::Unavailable)?;
        for id in revoke_grant_ids {
            if let Some(grant) = grants.iter_mut().find(|g| &g.grant_id == id) {
                grant.revoked = true;
            }
        }
        let revision = policy
            .revision
            .checked_add(1)
            .ok_or_else(|| PermissionError::InvalidConfiguration("revision exhausted".into()))?;
        *policy = PolicySnapshot {
            revision,
            config: next,
        };
        let snapshot = policy.clone();
        let current_grants = grants.clone();
        self.changed.send_replace(());
        Ok((snapshot, current_grants))
    }
    pub fn snapshot(&self) -> Result<PolicySnapshot, PermissionError> {
        self.policy
            .read()
            .map(|p| p.clone())
            .map_err(|_| PermissionError::InvalidConfiguration("policy lock unavailable".into()))
    }
    pub fn features(&self) -> PermissionFeatures {
        self.adapter.features()
    }
    pub(crate) fn replace(
        &self,
        expected_revision: u64,
        config: PermissionConfig,
    ) -> Result<PolicySnapshot, PermissionError> {
        validate(&config).map_err(|e| PermissionError::InvalidConfiguration(e.to_string()))?;
        let mut policy = self
            .policy
            .write()
            .map_err(|_| PermissionError::InvalidConfiguration("policy lock unavailable".into()))?;
        self.ensure_not_reserved()?;
        if policy.revision != expected_revision {
            return Err(PermissionError::StalePolicy);
        }
        let revision = policy
            .revision
            .checked_add(1)
            .ok_or_else(|| PermissionError::InvalidConfiguration("revision exhausted".into()))?;
        *policy = PolicySnapshot { revision, config };
        self.changed.send_replace(());
        Ok(policy.clone())
    }
    pub(crate) fn ensure_parent(
        &self,
        parent: Arc<PermissionController>,
    ) -> Result<(), PermissionError> {
        let existing = self
            .parent
            .read()
            .map_err(|_| PermissionError::Denied)?
            .clone();
        match existing {
            Some(current) if Arc::ptr_eq(&current, &parent) => Ok(()),
            Some(_) => Err(PermissionError::InvalidConfiguration(
                "prepared child has a different permission parent".into(),
            )),
            None => self.set_parent(parent),
        }
    }
    /// Bind once, before publishing a child. A ceiling is never replaced by a copied allowlist.
    pub(crate) fn set_parent(
        &self,
        parent: Arc<PermissionController>,
    ) -> Result<(), PermissionError> {
        let _policy = self.policy.read().map_err(|_| PermissionError::Denied)?;
        self.ensure_not_reserved()?;
        let mut slot = self.parent.write().map_err(|_| {
            PermissionError::InvalidConfiguration("ceiling lock unavailable".into())
        })?;
        if slot.is_some() || std::ptr::eq(self, Arc::as_ptr(&parent)) {
            return Err(PermissionError::InvalidConfiguration(
                "invalid delegation ceiling".into(),
            ));
        }
        // Reject cycles and bound ancestor evaluation work.
        let mut cursor = Some(parent.clone());
        let mut depth = 0;
        while let Some(current) = cursor {
            depth += 1;
            if depth > 16 || std::ptr::eq(self, Arc::as_ptr(&current)) {
                return Err(PermissionError::InvalidConfiguration(
                    "delegation ceiling cycle or depth".into(),
                ));
            }
            cursor = current
                .parent
                .try_read()
                .map_err(|_| {
                    PermissionError::InvalidConfiguration("ceiling busy or unavailable".into())
                })?
                .clone();
        }
        *slot = Some(parent);
        self.changed.send_replace(());
        Ok(())
    }
    pub(crate) fn lineage(
        &self,
    ) -> Result<Vec<(Arc<PermissionController>, PolicySnapshot)>, PermissionError> {
        let mut result = vec![];
        let mut cursor = self
            .parent
            .read()
            .map_err(|_| PermissionError::Denied)?
            .clone();
        while let Some(parent) = cursor {
            if result.len() >= 16 {
                return Err(PermissionError::InvalidConfiguration(
                    "controller ancestry depth budget (16 ancestors) exceeded".into(),
                ));
            }
            let snapshot = parent.snapshot()?;
            cursor = parent
                .parent
                .read()
                .map_err(|_| PermissionError::Denied)?
                .clone();
            result.push((parent, snapshot));
        }
        Ok(result)
    }
    /// Admission has evaluated this exact owner's Ask under the full chain
    /// budget. Resolve the interaction without compiling or copying it again.
    async fn resolve_ask(
        &self,
        snapshot: &PolicySnapshot,
        request: &PermissionRequest,
        tool_description: Option<&str>,
        state: &crate::State,
        issuer: &crate::context::Content,
        cancellation: &CancellationToken,
    ) -> Result<
        (
            Action,
            Option<Arc<dyn PermissionInteraction>>,
            Option<interaction::Denial>,
        ),
        PermissionError,
    > {
        let services = {
            let current = self.policy.read().map_err(|_| PermissionError::Denied)?;
            if current.revision != snapshot.revision {
                return Err(PermissionError::StalePolicy);
            }
            self.services
                .read()
                .map_err(|_| PermissionError::Review)?
                .clone()
        };
        if !self.adapter.features().interactive_ask {
            return Ok((Action::Deny, None, Some(interaction::Denial::unavailable())));
        }
        let attribution = AskAttribution {
            controller_id: self.identity,
            owning_session_id: self
                .owning_session_id()
                .unwrap_or_else(|_| request.session_id.clone()),
        };
        // Opening the lease-backed interaction precedes review. No executor can
        // therefore be bypassed by even a valid automatic reviewer Allow.
        let owner_request = request;
        let interaction = match self
            .adapter
            .open_interaction(owner_request, &attribution)
            .await?
        {
            Some(port) => port,
            None => Arc::new(interaction::CallbackInteraction {
                adapter: self.adapter.clone(),
                request: owner_request.clone(),
                deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(120),
            }),
        };
        let is_delegated_grant_start = request.subject.is_tool()
            && request.tool == "delegate"
            && request
                .arguments
                .get("auto_allow")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|rules| !rules.is_empty());
        let review_cancellation = cancellation.child_token();
        let _cancel_review = crate::utils::cancel::CancelOnDrop(review_cancellation.clone());
        let review_enabled =
            !is_delegated_grant_start && snapshot.config.review && services.is_some();
        let review = async {
            if !is_delegated_grant_start
                && snapshot.config.review
                && let Some(ReviewServices {
                    evaluator,
                    prompt_config,
                }) = services
            {
                crate::runtime::subagents::action_review::run(
                    evaluator.as_ref(),
                    &prompt_config,
                    state,
                    issuer,
                    request,
                    tool_description,
                    None,
                    &review_cancellation,
                )
                .await
            } else if snapshot.config.review && !is_delegated_grant_start {
                Err(PermissionError::Unavailable)
            } else {
                std::future::pending().await
            }
        };
        let user = interaction.user_reply();
        tokio::pin!(user, review);
        let initial_deadline = interaction.deadline();
        let mut review_done = false;
        let mut suggestion: Option<ReviewResult> = None;
        let mut deadline = initial_deadline;
        loop {
            tokio::select! { biased;
                _ = cancellation.cancelled() => return Err(PermissionError::Cancelled),
                answer = &mut user => {
                    review_cancellation.cancel();
                    if !review_done && review_enabled { let _ = (&mut review).await; }
                    let answer = answer?;
                    if answer.action == Action::Ask
                        || answer.reason.len() > 512
                        || (answer.action == Action::Allow && answer.user_reason.is_some())
                        || answer
                            .user_reason
                            .as_deref()
                            .is_some_and(|r| validate_user_reason(r).is_err())
                    {
                        return Ok((Action::Deny, None, Some(interaction::Denial::invalid_reply())));
                    }
                    let denial = (answer.action != Action::Allow).then(|| interaction::Denial::from_reply(&answer, None, state));
                    return Ok((answer.action, Some(interaction.clone()), denial));
                },
                result = &mut review, if !review_done => {
                    review_done = true;
                    let received_at = tokio::time::Instant::now();
                    if let Ok(result) = result
                        && result.action != Action::Ask
                        && received_at < initial_deadline
                    {
                        validate_review_result(&result, request).map_err(|e| PermissionError::InvalidConfiguration(e.to_string()))?;
                        // Exactly one full window, even across the original expiry.
                        deadline = interaction.review(&result, received_at).await?;
                        suggestion = Some(result);
                    }
                },
                _ = tokio::time::sleep_until(deadline) => {
                    review_cancellation.cancel();
                    let decision = match suggestion.take() {
                        Some(result) => Decision::new(result.action, result.reason, "review"),
                        None => Decision::new(Action::Deny, "permission deadline exceeded", "timeout"),
                    };
                    let answer = interaction.settle(&decision).await?;
                    let denial = (answer.action != Action::Allow).then(|| interaction::Denial::from_reply(&answer, Some(&decision), state));
                    return Ok((answer.action, Some(interaction.clone()), denial));
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn resolve_conditional_confirmation(
        &self,
        snapshot: &PolicySnapshot,
        request: &PermissionRequest,
        root: &Arc<PermissionController>,
        root_revision: u64,
        lineage: &[(Arc<PermissionController>, PolicySnapshot)],
        invocation_cancel: &CancellationToken,
        call_cancel: &CancellationToken,
    ) -> Result<bool, PermissionError> {
        {
            let current = self.policy.read().map_err(|_| PermissionError::Denied)?;
            if current.revision != snapshot.revision {
                return Err(PermissionError::StalePolicy);
            }
        }
        if !self.adapter.features().interactive_ask {
            return Ok(false);
        }
        let attribution = AskAttribution {
            controller_id: self.identity,
            owning_session_id: self
                .owning_session_id()
                .unwrap_or_else(|_| request.session_id.clone()),
        };
        let interaction = match self.adapter.open_interaction(request, &attribution).await? {
            Some(port) => port,
            None => Arc::new(interaction::CallbackInteraction {
                adapter: self.adapter.clone(),
                request: request.clone(),
                deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(120),
            }),
        };
        let user = interaction.user_reply();
        tokio::pin!(user);
        let deadline = interaction.deadline();
        loop {
            tokio::select! {
                biased;
                _ = invocation_cancel.cancelled() => {
                    let _ = interaction
                        .settle(&Decision::new(
                            Action::Deny,
                            "conditional confirmation cancelled",
                            "cancelled",
                        ))
                        .await;
                    return Err(PermissionError::Cancelled);
                }
                _ = call_cancel.cancelled() => {
                    let _ = interaction
                        .settle(&Decision::new(
                            Action::Deny,
                            "conditional confirmation cancelled",
                            "cancelled",
                        ))
                        .await;
                    return Err(PermissionError::Cancelled);
                }
                change = root.lineage_changed(root_revision, lineage) => {
                    change?;
                    if let Err(err) = root.ensure_witness(root_revision, lineage) {
                        let _ = interaction
                            .settle(&Decision::new(
                                Action::Deny,
                                "permission policy changed",
                                "stale",
                            ))
                            .await;
                        return Err(err);
                    }
                }
                answer = &mut user => {
                    root.ensure_witness(root_revision, lineage)?;
                    let answer = answer?;
                    if answer.action == Action::Ask
                        || answer.reason.len() > 512
                        || (answer.action == Action::Allow && answer.user_reason.is_some())
                        || answer
                            .user_reason
                            .as_deref()
                            .is_some_and(|r| validate_user_reason(r).is_err())
                    {
                        return Ok(false);
                    }
                    return Ok(answer.action == Action::Allow);
                }
                _ = tokio::time::sleep_until(deadline) => {
                    let decision = Decision::new(Action::Deny, "permission deadline exceeded", "timeout");
                    let answer = interaction.settle(&decision).await?;
                    root.ensure_witness(root_revision, lineage)?;
                    return Ok(answer.action == Action::Allow);
                }
            }
        }
    }
}
