//! Embedded session configuration, streaming turn handle, and lifecycle controls.

use crate::auditor::{EmbedAuditor, EmbedAuditorBridge, EmbedAuditorConfig};
use crate::client::{EmbedDecisionClient, EmbedModelClient, EmbedModelClientAdapter};
use crate::error::EmbedError;
use crate::permission::{EmbedPermissionAdapter, EmbedPermissionReviewer};
use crate::tool::{EmbedExternalTool, EmbedToolAdapter};
#[cfg(feature = "native-host")]
use crate::types::ResourceLimits;
use crate::types::{
    BoxStream, CancellationToken, ContentItem, ControlGenerateRequest, ControlGenerateResponse,
    DecisionRequest, DecisionResponse, EmbedEvent, EmbedHostConfig, EmbedStorageConfig, Limits,
    PermissionConfig, SessionInput, TransportConfig, Travel, WasmAgentConfig, WasmAgentSource,
};
use futures_util::stream;
use microcrab_generate_transport::Client;
#[cfg(feature = "native-host")]
use microcrab_host_native::NativeHost;
use microcrab_session::runtime::tool::Tool;
use microcrab_session::runtime::wasm::{ResolveBootstrap, WasmAgent, static_catalog};
use microcrab_session::runtime::{Runtime, ToolRegistration, builtin_tools};
use microcrab_session::{Journal, Session, SessionStream, TravelOutcome, TravelPlan};
use microcrab_storage::CreatorJournal;
use sha2::{Digest, Sha256};
#[cfg(feature = "fs")]
use std::fs::File;
#[cfg(feature = "fs")]
use std::io::Read;
#[cfg(feature = "native-host")]
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use uuid::Uuid;

/// Model provider source for an embedded session.
#[derive(Clone)]
pub enum EmbedModelSource {
    /// Built-in HTTP/SSE provider client configured via [`TransportConfig`].
    Transport(TransportConfig),
    Assembled(microcrab_session::Model<dyn Client>),
    /// Dynamic custom model implementation (e.g. Python/TS gateway or mock transport).
    Custom(Arc<dyn EmbedModelClient>),
}

/// Owned configuration for constructing an [`EmbedSession`].
pub struct EmbedSessionConfig {
    pub session_id: String,
    pub host: EmbedHostConfig,
    pub model: EmbedModelSource,
    pub roles: microcrab_session::ModelRoles,
    pub decision_client: Option<EmbedDecisionClient>,
    pub storage: EmbedStorageConfig,
    /// When supplied, use this scoped async storage port instead of the ephemeral default.
    /// Tuple is `(port, owner, restore)`.
    pub storage_port: Option<(
        Arc<dyn microcrab_storage::ir::RuntimeStoragePort>,
        String,
        bool,
    )>,
    pub wasm_agent: Option<WasmAgentConfig>,
    pub initial_mode: Option<String>,
    pub permissions: PermissionConfig,
    pub permission_reviewer: Option<Arc<dyn EmbedPermissionReviewer>>,
    pub review_timeout_ms: u64,
    pub auditor: Option<Arc<dyn EmbedAuditor>>,
    pub auditor_config: EmbedAuditorConfig,
    pub external_tools: Vec<Arc<dyn EmbedExternalTool>>,
    pub include_builtin_tools: bool,
    pub system_prompt: Option<String>,
    pub limits: Limits,
    pub auto_start: bool,
}

impl EmbedSessionConfig {
    /// Construct a minimal diskless configuration with an injected [`microcrab_host_api::Host`].
    pub fn with_host(host: Arc<dyn microcrab_host_api::Host>, model: EmbedModelSource) -> Self {
        Self {
            session_id: format!("embed-{}", Uuid::new_v4()),
            host: EmbedHostConfig::Injected(host),
            model,
            roles: Default::default(),
            decision_client: None,
            storage: EmbedStorageConfig::default(),
            storage_port: None,
            wasm_agent: None,
            initial_mode: None,
            permissions: PermissionConfig::default(),
            permission_reviewer: None,
            review_timeout_ms: 120_000,
            auditor: None,
            auditor_config: EmbedAuditorConfig::default(),
            external_tools: Vec::new(),
            include_builtin_tools: true,
            system_prompt: None,
            limits: Limits::default(),
            auto_start: false,
        }
    }

    /// Construct a minimal configuration targeting `workspace_root` and `model`.
    #[cfg(feature = "native-host")]
    pub fn new(workspace_root: PathBuf, model: EmbedModelSource) -> Self {
        Self {
            session_id: format!("embed-{}", Uuid::new_v4()),
            host: EmbedHostConfig::Native {
                workspace_root,
                limits: ResourceLimits::default(),
            },
            model,
            roles: Default::default(),
            decision_client: None,
            storage: EmbedStorageConfig::default(),
            storage_port: None,
            wasm_agent: None,
            initial_mode: None,
            permissions: PermissionConfig::default(),
            permission_reviewer: None,
            review_timeout_ms: 120_000,
            auditor: None,
            auditor_config: EmbedAuditorConfig::default(),
            external_tools: Vec::new(),
            include_builtin_tools: true,
            system_prompt: None,
            limits: Limits::default(),
            auto_start: false,
        }
    }
}

static NEXT_TURN_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

struct ActiveTurnSlot {
    active: Arc<Mutex<Option<(u64, CancellationToken)>>>,
    turn_id: u64,
}

impl ActiveTurnSlot {
    fn clear(&self) {
        let mut guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((current_id, _)) = guard.as_ref()
            && *current_id == self.turn_id
        {
            *guard = None;
        }
    }
}

impl Drop for ActiveTurnSlot {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Streaming handle for an active embedded turn. Dropping it cancels any in-flight work.
pub struct EmbedTurn {
    stream: SessionStream,
    cancel: CancellationToken,
    guard: Option<ActiveTurnSlot>,
    settlement: Option<microcrab_session::SettlementGuard>,
}

impl EmbedTurn {
    /// Cooperatively cancel this turn.
    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    fn release_ownership(&mut self) {
        drop(self.settlement.take());
        drop(self.guard.take());
    }

    /// Receive the next owned event from the turn, or `None` once settled.
    pub async fn next(&mut self) -> Option<Result<EmbedEvent, EmbedError>> {
        let next = self
            .stream
            .recv()
            .await
            .map(|res| res.map(EmbedEvent::from).map_err(EmbedError::from));
        if next.is_none() || matches!(next, Some(Err(_)) | Some(Ok(EmbedEvent::Finished { .. }))) {
            self.release_ownership();
        }
        next
    }

    /// Consume this turn handle into an owned `'static` [`BoxStream`] of [`EmbedEvent`]s.
    pub fn events(self) -> BoxStream<Result<EmbedEvent, EmbedError>> {
        Box::pin(stream::unfold(self, |mut turn| async move {
            turn.next().await.map(|item| (item, turn))
        }))
    }
}

impl Drop for EmbedTurn {
    fn drop(&mut self) {
        self.release_ownership();
    }
}

/// Narrow, owned-DTO handle wrapping a live `Session` + `CreatorJournal` + bridge adapters.
pub struct EmbedSession {
    session_id: String,
    session: Session,
    journal: Arc<CreatorJournal>,
    auditor_bridge: Option<Arc<EmbedAuditorBridge>>,
    external_tools: Vec<Arc<dyn Tool>>,
    initial_mode: Option<String>,
    wasm_agent_digest: Option<String>,
    active_turn: Arc<Mutex<Option<(u64, CancellationToken)>>>,
    start_gate: tokio::sync::Mutex<bool>,
    closed: AtomicBool,
}

impl EmbedSession {
    pub(crate) async fn open(
        config: EmbedSessionConfig,
        handle: tokio::runtime::Handle,
    ) -> Result<Self, EmbedError> {
        let session_id = config.session_id.clone();
        if session_id.trim().is_empty() {
            return Err(EmbedError::Config("session_id must not be empty".into()));
        }

        let host: Arc<dyn microcrab_host_api::Host> = match config.host {
            EmbedHostConfig::Injected(host) => host,
            #[cfg(feature = "native-host")]
            EmbedHostConfig::Native {
                workspace_root,
                limits,
            } => Arc::new(
                NativeHost::new(&workspace_root, limits)
                    .map_err(|err| EmbedError::Config(err.to_string()))?,
            ),
        };

        let mut registrations: Vec<ToolRegistration> = if config.include_builtin_tools {
            builtin_tools().into_iter().collect()
        } else {
            Vec::new()
        };

        let (journal, recover) = match config.storage_port {
            Some((port, owner, restore)) => {
                CreatorJournal::open(port, owner, session_id.clone(), restore)
                    .await
                    .map_err(EmbedError::from)?
            }
            None => open_journal(&config.storage, &session_id).await?,
        };
        let journal = Arc::new(journal);
        let mut loaded_agent_info = None;
        let mut agent_binding = None;
        let mut wasm_agent_digest = None;
        if let Some(wasm_cfg) = &config.wasm_agent {
            let (bytes, digest, label) = match &wasm_cfg.source {
                WasmAgentSource::Bytes(raw) => {
                    let digest = format!("{:x}", Sha256::digest(&raw[..]));
                    (raw.to_vec(), digest, "in-memory WASM bytes".to_owned())
                }
                #[cfg(feature = "fs")]
                WasmAgentSource::Path(path) => {
                    let (bytes, digest) =
                        read_bounded_wasm(path, wasm_cfg.limits.max_component_bytes)?;
                    (bytes, digest, path.display().to_string())
                }
            };
            if let Some(expected) = &wasm_cfg.expected_sha256 {
                let normalized = expected.trim().to_ascii_lowercase();
                if normalized != digest {
                    return Err(EmbedError::Wasm(format!(
                        "WASM SHA-256 mismatch for {label}: expected {normalized}, got {digest}",
                    )));
                }
            }
            let limits = wasm_cfg.limits.clone();
            let agent = if let Some(saved) = &recover {
                let bootstrap = ResolveBootstrap::from_recover(saved)?;
                WasmAgent::load_restored(
                    &bytes,
                    limits,
                    host.clone(),
                    bootstrap.agent(),
                    bootstrap.mode(),
                    &bootstrap,
                )?
            } else if let Some(mode) = &config.initial_mode {
                let catalog = static_catalog(&bytes, limits.clone())?;
                let [identity] = catalog.agents() else {
                    return Err(EmbedError::Config(
                        "Embed requires a single Agent identity".into(),
                    ));
                };
                WasmAgent::load_selected(&bytes, limits, host.clone(), &identity.name, mode)?
            } else {
                WasmAgent::load(&bytes, limits, host.clone())?
            };
            loaded_agent_info = agent.agents().first().cloned();
            agent_binding = Some(agent.lifecycle());
            for tool in agent.tools() {
                registrations.push(ToolRegistration::Wasm(tool));
            }
            wasm_agent_digest = Some(digest);
        }

        let mut external_tools: Vec<Arc<dyn Tool>> =
            Vec::with_capacity(config.external_tools.len());
        for ext in config.external_tools {
            let adapted = EmbedToolAdapter::into_tool(ext);
            registrations.push(ToolRegistration::External(Arc::clone(&adapted)));
            external_tools.push(adapted);
        }

        let permission_adapter = Arc::new(EmbedPermissionAdapter::new(
            config.permission_reviewer,
            Duration::from_millis(config.review_timeout_ms.max(1)),
        ));
        let runtime = Runtime::new(registrations, permission_adapter)?;
        let runtime = match agent_binding {
            Some(binding) => runtime.with_agent_binding(binding)?,
            None => runtime,
        };

        if config.decision_client.is_some() && config.roles.functional_decision.is_some() {
            return Err(EmbedError::Config(
                "duplicate Functional Decision selection".into(),
            ));
        }
        let (client, main_identity, main_max_output_tokens): (
            Arc<dyn Client>,
            Option<microcrab_session::ModelIdentity>,
            Option<u32>,
        ) = match config.model {
            EmbedModelSource::Transport(config) => {
                let model = microcrab_session::Model::generate(config, Default::default())?;
                let identity = model.identity().cloned();
                let cap = model.max_output_tokens();
                (model.client(), identity, cap)
            }
            EmbedModelSource::Assembled(model) => {
                let cap = model.max_output_tokens();
                (model.client(), model.identity().cloned(), cap)
            }
            EmbedModelSource::Custom(custom) => {
                (Arc::new(EmbedModelClientAdapter::new(custom)), None, None)
            }
        };

        let auditor_bridge = config
            .auditor
            .map(|auditor| EmbedAuditorBridge::new(auditor, config.auditor_config, handle));

        let mut builder = Session::builder_arc(client, runtime)
            .main_max_output_tokens(main_max_output_tokens)
            .model_roles(config.roles)
            .session_id(session_id.clone())
            .host(host)
            .limits(config.limits)
            .permissions(config.permissions)
            .journal_arc(journal.clone());
        if let Some(identity) = main_identity {
            builder = builder.main_identity(identity);
        }

        if let Some(agent) = loaded_agent_info {
            builder = builder.agent(agent);
        }
        if let Some(system_prompt) = config.system_prompt {
            builder = builder.system(system_prompt);
        }
        if let Some(bridge) = &auditor_bridge {
            builder = builder.auditor(Arc::clone(bridge));
        }
        if let Some(decision_client) = config.decision_client {
            builder = builder.decision_client(decision_client.inner_arc());
        }

        let session = match recover {
            Some(recover) => Session::restore(builder, recover).await?,
            None => builder.build()?,
        };

        let embed_session = Self {
            session_id,
            session,
            journal,
            auditor_bridge,
            external_tools,
            initial_mode: if config.wasm_agent.is_none() {
                config.initial_mode
            } else {
                None
            },
            wasm_agent_digest,
            active_turn: Arc::new(Mutex::new(None)),
            start_gate: tokio::sync::Mutex::new(false),
            closed: AtomicBool::new(false),
        };

        if config.auto_start
            && let Err(err) = embed_session.start().await
        {
            let _ = embed_session.close().await;
            return Err(err);
        }

        Ok(embed_session)
    }

    /// Stable session identifier.
    pub fn session_id(&self) -> String {
        self.session_id.clone()
    }

    /// Lowercase SHA-256 hex digest of the loaded WASM agent snapshot, if configured.
    pub fn wasm_agent_digest(&self) -> Option<String> {
        self.wasm_agent_digest.clone()
    }

    /// Start the underlying runtime (and select `initial_mode` if configured).
    pub async fn start(&self) -> Result<(), EmbedError> {
        let mut started = self.start_gate.lock().await;
        if self.closed.load(Ordering::Acquire) {
            return Err(EmbedError::Closed);
        }
        if *started {
            return Ok(());
        }
        self.session.start().await?;
        if let Some(mode) = &self.initial_mode {
            self.session.select_mode(mode.clone()).await?;
        }
        *started = true;
        Ok(())
    }

    /// Submit a structured [`SessionInput`] and receive a streaming [`EmbedTurn`] handle.
    pub async fn submit(&self, input: SessionInput) -> Result<EmbedTurn, EmbedError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(EmbedError::Closed);
        }
        let cancel = CancellationToken::new();
        let turn_id = NEXT_TURN_ID.fetch_add(1, Ordering::Relaxed);
        {
            let mut active = self.active_turn.lock().unwrap_or_else(|e| e.into_inner());
            if active.is_some() {
                return Err(EmbedError::Session("a turn is already active".into()));
            }
            *active = Some((turn_id, cancel.clone()));
        }

        let guard = ActiveTurnSlot {
            active: Arc::clone(&self.active_turn),
            turn_id,
        };

        let stream = self
            .session
            .stream_with_cancellation(input, cancel.clone())
            .await?;

        Ok(EmbedTurn {
            stream,
            cancel,
            guard: Some(guard),
            settlement: None,
        })
    }

    /// Query dynamic control-plane slash commands exported by the installed WASM Agent.
    pub async fn list_slash_commands(
        &self,
        cancel: CancellationToken,
    ) -> Result<Vec<crate::SlashCommandSpec>, EmbedError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(EmbedError::Closed);
        }
        self.session
            .list_slash_commands_with_cancellation(cancel)
            .await
            .map_err(EmbedError::from)
    }

    /// Execute an atomic Agent Guest slash batch (plus optional user input).
    /// Busy-safe read-only commands (`allow_while_busy`) stream without acquiring `active_turn`.
    pub async fn execute_slash_batch(
        &self,
        commands: Vec<crate::SlashInvocation>,
        user_input: Option<SessionInput>,
        cancel: CancellationToken,
    ) -> Result<EmbedTurn, EmbedError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(EmbedError::Closed);
        }
        let turn_id = NEXT_TURN_ID.fetch_add(1, Ordering::Relaxed);
        let guard = {
            let mut active = self.active_turn.lock().unwrap_or_else(|e| e.into_inner());
            if active.is_none() {
                *active = Some((turn_id, cancel.clone()));
                Some(ActiveTurnSlot {
                    active: Arc::clone(&self.active_turn),
                    turn_id,
                })
            } else {
                None
            }
        };
        let (stream, settlement) = self
            .session
            .stream_agent_slash_batch_with_settlement(commands, user_input, None, cancel.clone())
            .await?;
        // The previous turn may have settled while the Guest catalog was
        // being read. Only a real reservation may replace its cancellation slot.
        let guard = settlement.holds_reservation().then(|| {
            guard.unwrap_or_else(|| {
                *self.active_turn.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some((turn_id, cancel.clone()));
                ActiveTurnSlot {
                    active: Arc::clone(&self.active_turn),
                    turn_id,
                }
            })
        });
        Ok(EmbedTurn {
            stream,
            cancel,
            guard,
            settlement: Some(settlement),
        })
    }

    /// Convenience helper submitting plain UTF-8 user text.
    pub async fn submit_text(&self, text: String) -> Result<EmbedTurn, EmbedError> {
        self.submit(SessionInput::from(text)).await
    }

    /// Cancel the currently active turn, returning `true` if a turn was running.
    pub fn cancel_turn(&self) -> bool {
        let active = self.active_turn.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, token)) = active.as_ref() {
            token.cancel();
            true
        } else {
            false
        }
    }

    /// Switch agent mode at a safe boundary.
    pub async fn select_mode(&self, mode: String) -> Result<(), EmbedError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(EmbedError::Closed);
        }
        self.session.select_mode(mode).await?;
        Ok(())
    }

    /// Persist a durable recovery checkpoint in the session's journal.
    pub async fn checkpoint(&self) -> Result<(), EmbedError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(EmbedError::Closed);
        }
        let recover = self.session.checkpoint().await?;
        self.journal.commit(recover).await?;
        Ok(())
    }

    /// Navigate conversation and verified file history via `Travel`.
    pub async fn travel(&self, via: Travel) -> Result<(), EmbedError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(EmbedError::Closed);
        }
        let plan = self.journal.prepare_travel_plan(via).await?;
        let session_plan = TravelPlan {
            operation_id: Uuid::new_v4().to_string(),
            recover: plan.recover,
            direction: plan.direction,
            expected_head: plan.expected.checkpoint_id,
            target_head: plan.target.checkpoint_id,
            mutations: plan.mutations,
            crosses_barrier: plan.crosses_barrier,
        };
        match self
            .session
            .recover_with_travel(session_plan, Some(self.external_tools.clone()))
            .await
        {
            Ok(TravelOutcome::Committed) => Ok(()),
            Ok(TravelOutcome::RejectedPreEffect { reason }) => {
                self.journal.cancel_pending().await;
                Err(EmbedError::Session(format!("travel rejected: {reason}")))
            }
            Ok(TravelOutcome::RejectedCompensated { reason }) => {
                self.journal.cancel_pending().await;
                Err(EmbedError::Session(format!(
                    "travel compensated after failure: {reason}"
                )))
            }
            Ok(TravelOutcome::FailedUnverified(failure)) => {
                self.journal.cancel_pending().await;
                Err(EmbedError::Session(format!(
                    "travel failed unverified: {}",
                    failure.failure_message
                )))
            }
            Err(err) => {
                self.journal.cancel_pending().await;
                Err(EmbedError::from(err))
            }
        }
    }

    /// Owned snapshot of admitted conversation items in the active epoch.
    pub fn messages(&self) -> Vec<ContentItem> {
        self.session.messages()
    }

    /// Read current effective `ModelRoles` configured on the Session.
    pub fn model_roles(&self) -> microcrab_session::ModelRoles {
        self.session.model_roles()
    }

    /// Publish updated `ModelRoles` for future control-plane calls; existing futures stay pinned.
    pub fn replace_model_roles(
        &self,
        roles: microcrab_session::ModelRoles,
    ) -> Result<(), EmbedError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(EmbedError::Closed);
        }
        self.session
            .replace_model_roles(roles)
            .map_err(EmbedError::from)
    }

    /// Evaluate a strong-typed System 1 `DecisionRequest` without mutating Context,
    /// capturing the active route and limits synchronously before first `.poll()`.
    pub fn decision(
        &self,
        request: DecisionRequest,
        cancel: CancellationToken,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<DecisionResponse, EmbedError>> + Send + '_>,
    > {
        let closed = self.closed.load(Ordering::Acquire);
        let prepared = (!closed).then(|| self.session.prepare_decision());
        Box::pin(async move {
            if closed {
                return Err(EmbedError::Closed);
            }
            let prepared = prepared.expect("checked open").map_err(EmbedError::from)?;
            self.session
                .execute_prepared_decision(prepared, &request, cancel)
                .await
                .map_err(EmbedError::from)
        })
    }

    /// Run an isolated, tool-less System 2 generation without mutating Context,
    /// capturing the active route and limits synchronously before first `.poll()`.
    pub fn generate(
        &self,
        request: ControlGenerateRequest,
        cancel: CancellationToken,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<ControlGenerateResponse, EmbedError>>
                + Send
                + '_,
        >,
    > {
        let closed = self.closed.load(Ordering::Acquire);
        let prepared = (!closed).then(|| self.session.prepare_generate(request));
        Box::pin(async move {
            if closed {
                return Err(EmbedError::Closed);
            }
            let prepared = prepared.expect("checked open").map_err(EmbedError::from)?;
            self.session
                .execute_prepared_generate(prepared, cancel)
                .await
                .map_err(EmbedError::from)
        })
    }

    /// Flush queued audit records and surface any sticky backpressure or sink error.
    pub async fn flush_audit(&self) -> Result<(), EmbedError> {
        let Some(bridge) = &self.auditor_bridge else {
            return Ok(());
        };
        use microcrab_auditor::Auditor;
        bridge.flush().await.map_err(EmbedError::from)
    }

    /// Number of audit records dropped because the bounded audit queue overflowed.
    pub fn audit_dropped_count(&self) -> u64 {
        self.auditor_bridge
            .as_ref()
            .map_or(0, |bridge| bridge.dropped_count())
    }

    /// Close the session and flush/settle the bounded audit bridge cleanly.
    pub async fn close(&self) -> Result<(), EmbedError> {
        self.closed.store(true, Ordering::Release);
        let _ = self.cancel_turn();
        let session_result = self.session.close().await.map_err(EmbedError::from);
        let audit_result = match &self.auditor_bridge {
            Some(bridge) => {
                use microcrab_auditor::Auditor;
                bridge.settle_terminal().await.map_err(EmbedError::from)
            }
            None => Ok(()),
        };
        match (session_result, audit_result) {
            (Ok(()), Ok(())) => Ok(()),
            (Ok(()), Err(audit_err)) => Err(audit_err),
            (Err(EmbedError::Session(_)), Err(audit_err)) => Err(audit_err),
            (Err(session_err), _) => Err(session_err),
        }
    }
}

#[cfg(feature = "fs")]
fn read_bounded_wasm(
    path: &std::path::Path,
    max_component_bytes: usize,
) -> Result<(Vec<u8>, String), EmbedError> {
    let mut bytes = Vec::new();
    let limit = (max_component_bytes as u64).saturating_add(1);
    File::open(path)?.take(limit).read_to_end(&mut bytes)?;
    let digest = format!("{:x}", Sha256::digest(&bytes));
    Ok((bytes, digest))
}

async fn open_journal(
    storage: &EmbedStorageConfig,
    session_id: &str,
) -> Result<
    (
        CreatorJournal,
        Option<microcrab_session::runtime::journal::Recover>,
    ),
    EmbedError,
> {
    match storage {
        EmbedStorageConfig::Memory => CreatorJournal::ephemeral(session_id)
            .await
            .map_err(EmbedError::from),
    }
}
