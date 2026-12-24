//! External dependency assembly for Session-owned delegation.
mod restore;
#[cfg(test)]
mod tests;
use crate::{Children, DeclarativePermission, UsageAuditor, UsageLedger};
use async_trait::async_trait;
use microcrab_agent_types::AgentInfo;
use microcrab_auditor::{Auditor, NoopAuditor};
use microcrab_host_api::Host;
pub use microcrab_session::{ChildFactory, ChildSession, OwnedDelegateExecutor};
use microcrab_session::{
    Client, Error, Limits, Session,
    execution::process::ProcessControl,
    policy::PermissionController,
    runtime::{BuiltinTool, Runtime, ToolRegistration, tool::Tool},
};
use microcrab_storage::CreatorJournal;
use std::sync::Arc;

/// Logical lineage scope for a parent Session delegating child sessions (zero filesystem paths).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ParentLineageScope {
    pub owner: String,
    pub root_session: String,
    pub parent_session: String,
}

impl ParentLineageScope {
    pub fn new(
        owner: impl Into<String>,
        root_session: impl Into<String>,
        parent_session: impl Into<String>,
    ) -> Self {
        Self {
            owner: owner.into(),
            root_session: root_session.into(),
            parent_session: parent_session.into(),
        }
    }

    /// Ephemeral single-owner scope for in-memory embeddings and tests.
    pub fn ephemeral(parent_session: impl Into<String>) -> Self {
        let parent = parent_session.into();
        Self {
            owner: String::new(),
            root_session: parent.clone(),
            parent_session: parent,
        }
    }

    pub fn child(&self, child_session: impl Into<String>) -> ChildLineageScope {
        ChildLineageScope {
            owner: self.owner.clone(),
            root_session: self.root_session.clone(),
            parent_session: self.parent_session.clone(),
            child_session: child_session.into(),
        }
    }
}

/// Logical lineage scope identifying one delegated child session under its owner and root.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ChildLineageScope {
    pub owner: String,
    pub root_session: String,
    pub parent_session: String,
    pub child_session: String,
}

/// Native audit policy is injected; Python factories instead fork their callbacks.
/// Like ChildFactory::create, this future must release unpublished resources on
/// drop. It runs before the child Session lifecycle starts.
#[async_trait]
pub trait ChildAuditorFactory: Send + Sync {
    /// Native embeddings may retain the same typed owner for display attribution.
    /// Returning Some bypasses create, so the auditor is never opened twice.
    async fn create_native(
        &self,
        _scope: &ChildLineageScope,
        _journal: &CreatorJournal,
    ) -> Result<Option<Arc<crate::audit::NativeAuditor>>, Error> {
        Ok(None)
    }

    async fn create(
        &self,
        scope: &ChildLineageScope,
        journal: &CreatorJournal,
    ) -> Result<Arc<dyn Auditor>, Error>;
}

/// Server-selected persistence is injected so SQLite children never silently fall
/// back to file history.
/// Opening must be cancellation safe: retain ownership of partial resources until
/// they are returned or dropped, including results produced by blocking workers.
#[async_trait]
pub trait ChildJournalFactory: Send + Sync {
    /// A durable provider reserves the child identity in its own owner scope.
    /// A memory-only child needs only a fresh child session ID under `parent`.
    async fn reserve(
        &self,
        _parent: &ParentLineageScope,
    ) -> Result<Option<ChildLineageScope>, Error> {
        Ok(None)
    }
    async fn open(&self, scope: &ChildLineageScope) -> Result<CreatorJournal, Error>;
    /// A selected backend may supply durable consumption alongside its Journal.
    /// Without an injected ledger, usage remains in memory.
    async fn usage(&self, _scope: &ChildLineageScope) -> Result<Option<UsageLedger>, Error> {
        Ok(None)
    }
}

/// A display-enabled child client is assembled only after its exact child
/// identity and Journal exist. The factory owns cancellation-safe unpublished
/// resources and must not route child observations into the parent archive.
#[async_trait]
pub trait ChildDisplayFactory: Send + Sync {
    /// Return a lightweight issuing-route view sharing the factory's resource owner.
    fn for_epoch(&self, _epoch: u64) -> Option<Arc<dyn ChildDisplayFactory>> {
        None
    }
    /// Pre-resolve optional user-specified child model selection before any child
    /// directory, Journal, or runtime is created. Omission falls back to `for_epoch`.
    async fn for_request(
        &self,
        epoch: u64,
        model_id: Option<&str>,
        delegate: Option<Arc<dyn Client>>,
    ) -> Result<Option<Arc<dyn ChildDisplayFactory>>, Error> {
        if delegate.is_some() && model_id.is_none() {
            return Err(Error::tool("child routing cannot bind an explicit delegate model"));
        }
        if model_id.is_some() {
            return Err(Error::tool(
                "child display factory does not support model_id selection",
            ));
        }
        Ok(self.for_epoch(epoch))
    }
    /// Pre-resolve persisted child model selection during restore before opening DisplayRecorder.
    async fn for_restore(
        &self,
        _journal: &CreatorJournal,
    ) -> Result<Option<Arc<dyn ChildDisplayFactory>>, Error> {
        Ok(None)
    }
    /// Observe the actual child's acknowledged close. Factory-owned exact Journal,
    /// auditor and recorder references captured during create supply provenance.
    /// A failed close must never be promoted to a successful checkpoint witness.
    async fn finalize(
        &self,
        _session_id: &str,
        _session: &Session,
        _close_succeeded: bool,
    ) -> Result<(), Error> {
        Ok(())
    }

    async fn create(
        &self,
        scope: &ChildLineageScope,
        journal: &CreatorJournal,
        auditor: Option<Arc<crate::audit::NativeAuditor>>,
    ) -> Result<Arc<dyn Client>, Error>;
}

/// Depth remains one: child registrations deliberately exclude Delegate.
#[derive(Clone)]
pub struct NativeDelegateConfig {
    pub agent_binding: Option<microcrab_session::runtime::wasm::AgentLifecycle>,
    pub children: Children,
    pub aggregate: UsageLedger,
    pub client: Arc<dyn Client>,
    pub host: Arc<dyn Host>,
    /// Application-provided tools for children without a component binding.
    pub wasm: Vec<Arc<dyn Tool>>,
    pub external: Vec<Arc<dyn Tool>>,
    pub catalog: Vec<AgentInfo>,
    pub permissions: Arc<PermissionController>,
    pub limits: Limits,
    pub lineage: ParentLineageScope,
    pub system: Option<String>,
    pub auditors: Option<Arc<dyn ChildAuditorFactory>>,
    pub journals: Option<Arc<dyn ChildJournalFactory>>,
}

/// Read current admitted external definitions/executors at child assembly. The
/// source must not expose an unadmitted reconnect catalog or replay old calls.
#[async_trait]
pub trait ExternalToolSource: Send + Sync {
    async fn tools(&self) -> Result<Vec<Arc<dyn Tool>>, Error>;
}

/// Restore owner-scoped child settings and bind external persistence before any
/// child lifecycle or model effects. Implementations must be cancellation safe.
#[async_trait]
pub trait ChildConfiguration: Send + Sync {
    /// Check embedding-owned namespaces before creating or restoring a Session.
    fn validate_guest(&self, _guest: &microcrab_session::runtime::wasm::WasmAgent) -> Result<(), Error> {
        Ok(())
    }

    async fn apply(&self, child: &Session) -> Result<(), Error>;
}

#[derive(Clone)]
pub struct NativeChildFactory {
    roles: Arc<std::sync::RwLock<microcrab_session::ModelRoles>>,
    config: NativeDelegateConfig,
    prompt_config: Option<microcrab_session::context::system::PromptConfig>,
    external_source: Option<Arc<dyn ExternalToolSource>>,
    display_factory: Option<Arc<dyn ChildDisplayFactory>>,
    child_configuration: Option<Arc<dyn ChildConfiguration>>,
    permission_adapter: Arc<dyn microcrab_session::policy::SessionPermission>,
    round_limit_callback: Option<Arc<dyn microcrab_session::budget::RoundLimitCallback>>,
    attachment_resolver: Option<Arc<dyn microcrab_session::admission::image::AttachmentResolver>>,
}

impl NativeChildFactory {
    async fn child_runtime(
        &self,
        selected: AgentInfo,
        mode: &str,
        recover: Option<&microcrab_session::Recover>,
    ) -> Result<(AgentInfo, Runtime), Error> {
        let (agent, wasm, binding) = if let Some(binding) = &self.config.agent_binding {
            if !self.config.wasm.is_empty() {
                return Err(Error::config("bound children must resolve their own Guest tools"));
            }
            let bootstrap = recover
                .map(microcrab_session::runtime::wasm::ResolveBootstrap::from_recover)
                .transpose()?;
            let binding = binding.clone();
            let host = self.config.host.clone();
            let name = selected.name.clone();
            let selected_mode = mode.to_owned();
            let guest = tokio::task::spawn_blocking(move || {
                binding.resolve_selected(host, &name, &selected_mode, bootstrap.as_ref())
            }).await.map_err(|_| Error::tool("child Agent resolution worker stopped unexpectedly"))??;
            let (resolved, _) = select_child(guest.agents(), None, &selected.name, Some(mode))?;
            if microcrab_agent_types::catalog::AgentIdentity::from(&resolved)
                != microcrab_agent_types::catalog::AgentIdentity::from(&selected)
            {
                return Err(Error::denied("child Agent differs from the selected static identity"));
            }
            if let Some(configuration) = &self.child_configuration {
                configuration.validate_guest(&guest)?;
            }
            (resolved, guest.tools(), Some(guest.lifecycle()))
        } else {
            (selected, self.config.wasm.clone(), None)
        };
        let mut registrations = wasm.into_iter().map(ToolRegistration::Wasm).collect::<Vec<_>>();
        let external = match &self.external_source {
            Some(source) => source.tools().await?,
            None => self.config.external.clone(),
        };
        registrations.extend(external.into_iter().map(ToolRegistration::External));
        registrations.extend([
            ToolRegistration::Builtin(BuiltinTool::Reference),
            ToolRegistration::Builtin(BuiltinTool::Job),
            ToolRegistration::Builtin(BuiltinTool::Sleep),
            ToolRegistration::Builtin(BuiltinTool::SwitchMode),
        ]);
        let runtime = Runtime::new(registrations, self.permission_adapter.clone())?;
        let runtime = match binding {
            Some(binding) => runtime.with_agent_binding(binding)?,
            None => runtime,
        };
        Ok((agent, runtime))
    }

    pub fn prompt_config(
        mut self,
        config: microcrab_session::context::system::PromptConfig,
    ) -> Self {
        self.prompt_config = Some(config);
        self
    }
    pub fn new(config: NativeDelegateConfig) -> Self {
        Self {
            config,
            roles: Arc::new(std::sync::RwLock::new(Default::default())),
            prompt_config: None,
            external_source: None,
            display_factory: None,
            child_configuration: None,
            permission_adapter: Arc::new(DeclarativePermission),
            round_limit_callback: None,
            attachment_resolver: None,
        }
    }

    pub fn with_model_roles(self, roles: microcrab_session::ModelRoles) -> Self {
        self.replace_model_roles(roles);
        self
    }

    pub fn replace_model_roles(&self, roles: microcrab_session::ModelRoles) {
        *self.roles.write().unwrap_or_else(|e| e.into_inner()) = roles;
    }

    pub(super) fn current_model_roles(&self) -> microcrab_session::ModelRoles {
        self.roles.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn with_child_configuration(mut self, configuration: Arc<dyn ChildConfiguration>) -> Self {
        self.child_configuration = Some(configuration);
        self
    }
    pub fn with_display_factory(mut self, factory: Arc<dyn ChildDisplayFactory>) -> Self {
        self.display_factory = Some(factory);
        self
    }

    pub fn with_round_limit_callback(
        mut self,
        callback: Arc<dyn microcrab_session::budget::RoundLimitCallback>,
    ) -> Self {
        self.round_limit_callback = Some(callback);
        self
    }

    pub fn with_attachment_resolver(
        mut self,
        resolver: Arc<dyn microcrab_session::admission::image::AttachmentResolver>,
    ) -> Self {
        self.attachment_resolver = Some(resolver);
        self
    }

    pub fn with_external_source(mut self, source: Arc<dyn ExternalToolSource>) -> Self {
        self.external_source = Some(source);
        self
    }

    pub fn with_permission_adapter(
        mut self,
        adapter: Arc<dyn microcrab_session::policy::SessionPermission>,
    ) -> Self {
        self.permission_adapter = adapter;
        self
    }

    pub fn executor_with_external_source(
        config: NativeDelegateConfig,
        source: Arc<dyn ExternalToolSource>,
    ) -> OwnedDelegateExecutor {
        let children = config.children.clone();
        OwnedDelegateExecutor::new(
            children,
            Arc::new(Self {
                config,
                roles: Default::default(),
                prompt_config: None,
                external_source: Some(source),
                display_factory: None,
                child_configuration: None,
                permission_adapter: Arc::new(DeclarativePermission),
                round_limit_callback: None,
                attachment_resolver: None,
            }),
        )
    }

    pub fn executor(config: NativeDelegateConfig) -> OwnedDelegateExecutor {
        OwnedDelegateExecutor::new(config.children.clone(), Arc::new(Self::new(config)))
    }
}

#[async_trait]
impl ChildFactory for NativeChildFactory {
    async fn configure(&self, child: &ChildSession) -> Result<(), Error> {
        if let Some(configuration) = &self.child_configuration {
            configuration.apply(&child.session).await?;
        }
        Ok(())
    }
    async fn create_for_request(
        &self,
        caller_mode: Option<&str>,
        target: &str,
        requested_mode: Option<&str>,
        context_mode: &str,
        model_id: Option<&str>,
        parent_processes: Arc<dyn ProcessControl>,
        issuer_epoch: u64,
        issuer_models: Option<(Option<microcrab_session::Model<dyn Client>>, microcrab_session::ModelRoles)>,
    ) -> Result<ChildSession, Error> {
        let mut captured = self.clone();
        if let Some((routed_main, roles)) = issuer_models {
            if let Some(main) = routed_main {
                captured.config.client = main.client();
            }
            captured.roles = Arc::new(std::sync::RwLock::new(roles));
        }
        match &self.display_factory {
            Some(factory) => {
                let delegate_client = captured
                    .current_model_roles()
                    .delegate_generate
                    .as_ref()
                    .map(microcrab_session::Model::client);
                if let Some(scoped) = factory.for_request(
                    issuer_epoch,
                    model_id,
                    delegate_client,
                ).await? {
                    captured.display_factory = Some(scoped);
                }
            }
            None if model_id.is_some() => {
                return Err(Error::tool(
                    "delegate child factory does not support model_id selection without a display/routing factory",
                ));
            }
            None => {}
        }
        captured
            .create(
                caller_mode,
                target,
                requested_mode,
                context_mode,
                parent_processes,
            )
            .await
    }
    async fn create_for_epoch(
        &self,
        caller_mode: Option<&str>,
        target: &str,
        requested_mode: Option<&str>,
        context_mode: &str,
        parent_processes: Arc<dyn ProcessControl>,
        issuer_epoch: u64,
    ) -> Result<ChildSession, Error> {
        let mut captured = self.clone();
        if let Some(factory) = &self.display_factory
            && let Some(scoped) = factory.for_epoch(issuer_epoch)
        {
            captured.display_factory = Some(scoped);
        }
        captured
            .create(
                caller_mode,
                target,
                requested_mode,
                context_mode,
                parent_processes,
            )
            .await
    }
    async fn finalize(&self, child: &ChildSession, close_succeeded: bool) -> Result<(), Error> {
        if let Some(factory) = &self.display_factory {
            factory
                .finalize(&child.id, &child.session, close_succeeded)
                .await?;
        }
        Ok(())
    }

    async fn create(
        &self,
        caller_mode: Option<&str>,
        target: &str,
        requested_mode: Option<&str>,
        _context_mode: &str,
        parent_processes: Arc<dyn ProcessControl>,
    ) -> Result<ChildSession, Error> {
        let config = &self.config;
        let (agent, mode) = select_child(&config.catalog, caller_mode, target, requested_mode)?;
        let (agent, runtime) = self.child_runtime(agent, &mode, None).await?;
        let mut prompts = self.prompt_config.clone().unwrap_or_default();
        if let Some(system) = &config.system {
            prompts.system_template = system.clone();
        }
        prompts.render_system(Some(&agent))?;
        let reserved = match &config.journals {
            Some(factory) => factory.reserve(&config.lineage).await?,
            None => None,
        };
        let scope = match reserved {
            Some(scope) => scope,
            None => {
                let id = format!(
                    "{:x}",
                    <sha2::Sha256 as sha2::Digest>::digest(uuid::Uuid::new_v4().as_bytes())
                )[..16]
                    .to_owned();
                config.lineage.child(id)
            }
        };
        let id = scope.child_session.clone();
        let journal = match &config.journals {
            Some(factory) => factory.open(&scope).await?,
            None => CreatorJournal::ephemeral(id.clone()).await?.0,
        };
        let selected_ledger = match &config.journals {
            Some(factory) => factory.usage(&scope).await?,
            None => None,
        };
        let ledger = match selected_ledger {
            Some(ledger) => ledger,
            None => UsageLedger::memory()?,
        };
        let native_auditor = match &config.auditors {
            Some(factory) => factory.create_native(&scope, &journal).await?,
            None => None,
        };
        let sink: Arc<dyn Auditor> = match &native_auditor {
            Some(auditor) => auditor.clone(),
            None => match &config.auditors {
                Some(factory) => factory.create(&scope, &journal).await?,
                None => Arc::new(NoopAuditor),
            },
        };
        let auditor: Arc<dyn Auditor> = Arc::new(UsageAuditor::new_child(
            ledger.clone(),
            config.aggregate.clone(),
            sink,
        ));
        let live_roles = self.current_model_roles();
        let client = match &self.display_factory {
            Some(factory) => {
                factory
                    .create(&scope, &journal, native_auditor)
                    .await?
            }
            None => live_roles.delegate(|| config.client.clone()),
        };
        let mut builder =
            inherit_policy(Session::builder_arc(client, runtime).model_roles(live_roles), &config.permissions)?
                .session_id(id.clone())
                .processes_parent(parent_processes)
                .catalog(Vec::new())
                .is_main(false)
                .host(config.host.clone())
                .limits(config.limits.clone())
                .agent(agent)
                .auditor(auditor.clone())
                .journal(journal);
        if let Some(callback) = &self.round_limit_callback {
            builder = builder.round_limit_callback(callback.clone());
        }
        if let Some(resolver) = &self.attachment_resolver {
            builder = builder.attachment_resolver(resolver.clone());
        }
        if let Some(prompt_config) = &self.prompt_config {
            builder = builder.prompt_config(prompt_config.clone());
        }
        if let Some(system) = &config.system {
            builder = builder.system(system.clone());
        }
        let session = builder.build()?;
        Ok(ChildSession {
            id,
            session,
            mode,
            ledger: Arc::new(ledger),
            auditor,
        })
    }
}

/// Preserve explicit overrides and a live parent ceiling, then install the child's
/// own agent/mode defaults through normal Session initialization.
pub fn inherit_policy(
    builder: microcrab_session::SessionBuilder,
    parent: &Arc<PermissionController>,
) -> Result<microcrab_session::SessionBuilder, Error> {
    let policy = parent
        .snapshot()
        .map_err(|error| Error::config_with_private(error.public_reason(), error.to_string()))?;
    Ok(builder
        .permissions(policy.config)
        .permission_parent(parent.clone()))
}

pub use microcrab_session::runtime::tool::delegate::select_child;
