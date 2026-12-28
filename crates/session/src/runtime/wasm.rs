//! Agent components with epoch-owned stores, per-call budgets, and narrow imports.
//! Discovery can read frozen HostInfo but cannot execute Host capabilities.
//! Tool execution follows the Session permission gate; no WASI linker is installed.
//!
//! The Runtime and Host provide general interfaces and enforce the authority,
//! resource and lifecycle boundaries they own. Never hard-code behavior for a
//! particular Agent component, its tool or mode names, its argument vocabulary,
//! or its choice of an otherwise valid output. Agent behavior belongs in the
//! Guest. If an existing interface cannot express a use case, extend a reusable
//! capability contract instead of adding an Agent-specific exception.

mod actor;
mod aot_cache;
pub use aot_cache::{AotCacheKey, AotCacheStore, install_aot_cache};
#[cfg(test)]
mod cleanup_tests;
pub(crate) mod collaboration_hooks;
mod communication;
mod epoch;
mod foreground;
use foreground::*;
mod framed;
mod host_fs;
mod host_net;
mod host_process;
mod lifecycle;
pub(crate) mod lifecycle_hooks;
#[cfg(test)]
mod media_tests;
pub(crate) mod mutation_scope;
pub(crate) mod mutation_travel;
mod probe;
mod references;
use probe::*;
pub use probe::{PreparedSelection, ResolveBootstrap, WasmProbeReport, static_catalog};
pub(crate) mod round_hooks;
pub(crate) mod slash_hooks;
mod stream_job;
pub use lifecycle::AgentLifecycle;
pub(crate) use mutation_scope::{MutationOwner, MutationScope};
mod output;
mod tool;
use tool::*;
mod script;
#[cfg(test)]
pub(crate) mod test_admission;
pub(crate) use epoch::EpochInstances;

use super::execution::ToolOutput as NativeToolOutput;
use super::tool::{Tool, ToolContext};
use crate::Error;
use crate::observation::wasm::{EvidenceBoundary, FailureEvidence, Phase};
use crate::state::wasm::SessionBinding;
use crate::utils::cancel::CancelOnDrop;
use async_trait::async_trait;
use communication::host_info_import;
use microcrab_agent_types::AgentInfo;
use microcrab_host_api::Host;
use microcrab_protocol::ToolDefinition;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Condvar, Mutex, OnceLock, atomic::Ordering};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;
use wasmtime::component::{Accessor, Component, Linker, types::ComponentItem};
use wasmtime::{Config, Engine, Store, StoreLimits, StoreLimitsBuilder, UpdateDeadline};

include!(concat!(env!("OUT_DIR"), "/runtime-bindings.rs"));
use creation::{Creation, CreationOrigin, InitResult};
use microcrab_agent_wit::{
    HOST_FS_ASYNC_INTERFACE, HOST_FS_INTERFACE, HOST_INFO_INTERFACE, HOST_NET_INTERFACE,
    HOST_PROCESS_INTERFACE, SESSION_TYPES_INTERFACE,
};

pub(super) fn run_async<T: Send, F: std::future::Future<Output = T> + Send>(
    runtime: Option<&tokio::runtime::Handle>,
    fut: F,
) -> T {
    let resolved = runtime
        .cloned()
        .or_else(|| tokio::runtime::Handle::try_current().ok());
    match resolved {
        Some(handle) => {
            if tokio::runtime::Handle::try_current().is_err() {
                handle.block_on(fut)
            } else if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
                tokio::task::block_in_place(|| handle.block_on(fut))
            } else {
                std::thread::scope(|scope| {
                    scope
                        .spawn(|| handle.block_on(fut))
                        .join()
                        .expect("host worker panicked")
                })
            }
        }
        None => tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("temp tokio runtime")
            .block_on(fut),
    }
}

pub(super) fn block_on_host<T: Send, F: std::future::Future<Output = T> + Send>(
    runtime: &tokio::runtime::Handle,
    fut: F,
) -> T {
    run_async(Some(runtime), fut)
}

/// All budgets are host-owned. Memory is capped across at most one linear memory.
#[derive(Debug, Clone)]
pub struct WasmLimits {
    pub memory_bytes: usize,
    pub timeout_ms: u64,
    pub max_input_bytes: usize,
    pub max_output_bytes: usize,
    pub max_component_bytes: usize,
}
impl Default for WasmLimits {
    fn default() -> Self {
        Self {
            memory_bytes: 64 * 1024 * 1024,
            timeout_ms: 2_000,
            max_input_bytes: 1024 * 1024,
            max_output_bytes: 1024 * 1024,
            max_component_bytes: 16 * 1024 * 1024,
        }
    }
}
impl WasmLimits {
    fn validate(&self) -> Result<(), Error> {
        if self.memory_bytes == 0
            || self.timeout_ms == 0
            || self.timeout_ms > 60_000
            || self.max_input_bytes == 0
            || self.max_output_bytes == 0
            || self.max_component_bytes == 0
        {
            return Err(Error::Config(
                "WASM budgets must be positive and timeout must be <= 60000 ms".into(),
            ));
        }
        Ok(())
    }
}

// Internal producer envelope: a 2048-byte safe reason can expand sixfold in
// JSON. This bound covers that expansion and the closed diagnostic metadata;
// the frozen guest ABI and its public reason bound remain unchanged.
const MAX_DIAGNOSTIC_CARRIER_BYTES: usize = 16 * 1024;
fn encode_diagnostic(diagnostic: &crate::observation::diagnostics::ToolDiagnostic) -> String {
    let encoded = format!("tool_diagnostic:{}", serde_json::json!(diagnostic));
    assert!(
        encoded.len() <= MAX_DIAGNOSTIC_CARRIER_BYTES,
        "closed diagnostic exceeds internal carrier bound"
    );
    encoded
}
fn admission_error(error: crate::policy::PermissionError) -> Error {
    match error {
        crate::policy::PermissionError::Cancelled => Error::Cancelled,
        error => Error::denied_with_private(error.public_reason(), error.to_string()),
    }
}
fn decode_diagnostic(message: &str) -> Option<crate::observation::diagnostics::ToolDiagnostic> {
    if message.len() > MAX_DIAGNOSTIC_CARRIER_BYTES {
        return None;
    }
    serde_json::from_str(message.strip_prefix("tool_diagnostic:")?).ok()
}

pub(super) fn find_unique_agent_interface<'a>(
    items: impl Iterator<Item = &'a str>,
    interface_name: &str,
    direction: &str,
) -> Result<Option<String>, Error> {
    let mut matched: Option<&'a str> = None;
    for name in items {
        if let Some(found) = microcrab_agent_wit::match_agent_interface(name, interface_name) {
            if matched.is_some() {
                return Err(Error::Wasm(
                    format!(
                        "component declares multiple compatible {direction} {interface_name} interfaces"
                    )
                    .into(),
                ));
            }
            matched = Some(found);
        }
    }
    Ok(matched.map(str::to_owned))
}

type InlineInvoke =
    wasmtime::component::TypedFunc<(String, String), (Result<AbiToolOutput, AbiToolFailure>,)>;

struct GuestBindings {
    essential: Runtime,
    creation: Option<Creation>,
    project: Option<wasmtime::component::TypedFunc<(), (Result<String, String>,)>>,
    inline: Option<InlineInvoke>,
    framed: Option<framed::Invoke>,
    lifecycle: Option<lifecycle_hooks::OnEventFunc>,
    round: Option<round_hooks::OnRoundFunc>,
    collaboration: Option<collaboration_hooks::OnCollaborationFunc>,
    slash: Option<slash_hooks::SlashFuncs>,
}

use microcrab::session::types::{ToolFailure as AbiToolFailure, ToolOutput as AbiToolOutput};

impl GuestBindings {
    fn new(
        store: &mut Store<RuntimeState>,
        instance: &wasmtime::component::Instance,
        framed: Option<&framed::FramedInterfaces>,
        lifecycle_interface: Option<&str>,
        round_interface: Option<&str>,
        collaboration_interface: Option<&str>,
        slash_interface: Option<&str>,
    ) -> wasmtime::Result<Self> {
        let essential = Runtime::new(&mut *store, instance)?;
        let creation = instance
            .get_export_index(&mut *store, None, "on-session-created")
            .map(|_| Creation::new(&mut *store, instance))
            .transpose()?;
        let project = instance
            .get_export_index(&mut *store, None, "project-tools")
            .map(|index| instance.get_typed_func(&mut *store, index))
            .transpose()?;
        let inline = instance
            .get_export_index(&mut *store, None, "invoke")
            .map(|index| instance.get_typed_func(&mut *store, index))
            .transpose()?;
        let framed = framed
            .map(|interfaces| framed::bind(store, instance, &interfaces.framed_invoke))
            .transpose()?;
        let lifecycle = lifecycle_interface
            .map(|interface| lifecycle_hooks::bind(store, instance, interface))
            .transpose()?;
        let round = round_interface
            .map(|interface| round_hooks::bind(store, instance, interface))
            .transpose()?;
        let collaboration = collaboration_interface
            .map(|interface| collaboration_hooks::bind(store, instance, interface))
            .transpose()?;
        let slash = slash_interface
            .map(|interface| slash_hooks::bind(store, instance, interface))
            .transpose()?;
        Ok(Self {
            essential,
            creation,
            project,
            inline,
            framed,
            lifecycle,
            round,
            collaboration,
            slash,
        })
    }

    async fn call_invoke(
        &self,
        accessor: &Accessor<RuntimeState>,
        name: String,
        arguments: String,
    ) -> wasmtime::Result<Result<AbiToolOutput, AbiToolFailure>> {
        let invoke = self
            .inline
            .ok_or_else(|| wasmtime::Error::msg("Agent has no invoke export"))?;
        let (result,) = invoke.call_concurrent(accessor, (name, arguments)).await?;
        Ok(result)
    }
}

struct Compiled {
    source: Arc<[u8]>,
    identities: Arc<microcrab_agent_types::catalog::StaticCatalog>,
    engine: Engine,
    component: Component,
    framed: Option<framed::FramedInterfaces>,
    limits: WasmLimits,
    host: Option<Arc<dyn Host>>,
    host_info_json: Arc<Result<String, String>>,
    session_script: bool,
    script_profile: script::ScriptProfile,
    evidence_component: String,
    // Unique registered component/Host binding; code hashes are descriptive only.
    admission_identity: String,
    glob_paths_linked: bool,
    mutation_interface: Option<String>,
    lifecycle_interface: Option<String>,
    round_interface: Option<String>,
    collaboration_interface: Option<String>,
    slash_interface: Option<String>,
    agents: std::sync::OnceLock<Vec<AgentInfo>>,
    resolved_mode: String,
}

/// An immutable agent catalog. Cloned tool handles share compiled code and Host;
/// Session managers own epoch instances and direct invocations use fresh stores.
pub struct WasmAgent {
    lifecycle: AgentLifecycle,
    modes: Vec<String>,
    tools: Vec<Arc<dyn Tool>>,
    mutation_travel: bool,
    has_lifecycle: bool,
    has_round_hooks: bool,
    has_collaboration_hooks: bool,
    has_slash_commands: bool,
}
/// Structured read-only probe report for uploaded or shared Agent WASM components.
impl WasmAgent {
    /// Load administrator-provisioned bytes and discover the catalog without
    /// executing Host capabilities. Callers may run this synchronous work on a
    /// worker; no Tokio runtime is needed.
    pub fn load(bytes: &[u8], limits: WasmLimits, host: Arc<dyn Host>) -> Result<Self, Error> {
        inspect_component(bytes, limits, host, None, None)
            .map(|inspected| inspected.agent)
            .map_err(|failure| failure.error)
    }

    /// Compile and validate the selected registration without instantiating the
    /// component or executing any Guest export. Listing uses `static_catalog`.
    pub fn prepare_selected(
        bytes: &[u8],
        limits: WasmLimits,
        host: Arc<dyn Host>,
        agent: &str,
        mode: &str,
    ) -> Result<PreparedSelection, Error> {
        prepare_component(bytes, limits, host, Some((agent, mode)), None)
            .map_err(|failure| failure.error)
    }

    /// Select exactly one identity before running Guest preparation.
    pub fn load_selected(
        bytes: &[u8],
        limits: WasmLimits,
        host: Arc<dyn Host>,
        agent: &str,
        mode: &str,
    ) -> Result<Self, Error> {
        Self::prepare_selected(bytes, limits, host, agent, mode)?.discover()
    }

    /// Reuse exactly the snapshot selected for this restoration attempt.
    pub fn prepare_restored(
        bytes: &[u8],
        limits: WasmLimits,
        host: Arc<dyn Host>,
        agent: &str,
        mode: &str,
        bootstrap: &ResolveBootstrap,
    ) -> Result<PreparedSelection, Error> {
        prepare_component(bytes, limits, host, Some((agent, mode)), Some(bootstrap))
            .map_err(|failure| failure.error)
    }

    /// Discover a retained selection without granting Session authority.
    pub fn load_restored(
        bytes: &[u8],
        limits: WasmLimits,
        host: Arc<dyn Host>,
        agent: &str,
        mode: &str,
        bootstrap: &ResolveBootstrap,
    ) -> Result<Self, Error> {
        Self::prepare_restored(bytes, limits, host, agent, mode, bootstrap)?.discover()
    }

    /// Read-only bounded probe inspecting component compilation, WIT imports,
    /// linker instantiation and resolution without running creation hooks.
    pub fn probe(bytes: &[u8], limits: WasmLimits, host: Arc<dyn Host>) -> WasmProbeReport {
        let digest = crate::observation::wasm::digest(bytes);
        match probe_selections(bytes, limits, host) {
            Ok((inspected, agents)) => WasmProbeReport {
                healthy: true,
                digest,
                bytes: bytes.len(),
                abi_version: Some(inspected.abi_version),
                declared_imports: inspected.declared_imports,
                capabilities: inspected.capabilities,
                agents,
                failure_phase: None,
                failure_code: None,
                diagnostic: None,
            },
            Err(failure) => WasmProbeReport {
                healthy: false,
                digest,
                bytes: bytes.len(),
                abi_version: failure.abi_version,
                declared_imports: failure.declared_imports,
                capabilities: failure.capabilities,
                agents: Vec::new(),
                failure_phase: Some(failure.phase.into()),
                failure_code: Some(failure.code.into()),
                diagnostic: Some(failure.diagnostic),
            },
        }
    }
    /// The component exports the versioned mutation travel interface.
    /// File recovery still requires authorized evidence for the exact invocation.
    pub fn supports_mutation_travel(&self) -> bool {
        self.mutation_travel
    }

    /// The component exports the versioned lifecycle interface.
    pub fn supports_lifecycle(&self) -> bool {
        self.has_lifecycle
    }

    /// The component exports the versioned round hook interface.
    pub fn supports_round_hooks(&self) -> bool {
        self.has_round_hooks
    }

    /// The component exports the versioned collaboration interface.
    pub fn supports_collaboration_hooks(&self) -> bool {
        self.has_collaboration_hooks
    }

    /// The component exports the versioned slash commands interface.
    pub fn supports_slash_commands(&self) -> bool {
        self.has_slash_commands
    }

    pub fn agents(&self) -> &[AgentInfo] {
        self.lifecycle.agents()
    }
    /// All selectable identities in declaration order. Only the active Agent
    /// has executable metadata; every delegate must resolve independently.
    pub fn selection_catalog(&self) -> Vec<AgentInfo> {
        self.lifecycle
            .compiled
            .identities
            .agents()
            .iter()
            .map(|identity| {
                self.agents()
                    .iter()
                    .find(|agent| agent.name == identity.name)
                    .cloned()
                    .unwrap_or_else(|| identity.unresolved())
            })
            .collect()
    }
    /// Retains the exact loaded component even when it advertises no tools.
    pub fn lifecycle(&self) -> AgentLifecycle {
        self.lifecycle.clone()
    }
    pub fn modes(&self) -> &[String] {
        &self.modes
    }
    pub fn tools(&self) -> Vec<Arc<dyn Tool>> {
        self.tools.clone()
    }
}

struct WasmTool {
    compiled: Arc<Compiled>,
    definition: ToolDefinition,
}

const COMPONENT_CACHE_CAPACITY: usize = 8;

fn shared_engine() -> &'static Engine {
    static SHARED_ENGINE: OnceLock<Engine> = OnceLock::new();
    SHARED_ENGINE.get_or_init(|| {
        let mut config = Config::new();
        config
            .wasm_component_model(true)
            .wasm_component_model_async(true)
            .wasm_component_model_async_stackful(true)
            .epoch_interruption(true)
            // Keep per-linear-memory virtual reservations bounded (allowing dynamic
            // growth up to each session's StoreLimits) instead of Wasmtime's 4 GiB default.
            .memory_reservation(64 * 1024 * 1024)
            .memory_reservation_for_growth(64 * 1024 * 1024)
            .memory_guard_size(64 * 1024);
        Engine::new(&config).expect("valid wasmtime config")
    })
}

pub(super) fn compile_with_aot_store(
    engine: &Engine,
    bytes: &[u8],
    aot_store: Option<&std::sync::Arc<dyn AotCacheStore>>,
) -> Result<Component, Error> {
    use sha2::{Digest, Sha256};

    let digest: [u8; 32] = Sha256::digest(bytes).into();
    let key = aot_store.map(|_| AotCacheKey {
        wasm_sha256: digest,
        engine_compat_sha256: aot_cache::engine_compat_sha256(engine),
    });

    if let (Some(store), Some(cache_key)) = (aot_store, key.as_ref())
        && let Some(cwasm) = store.load(cache_key)
    {
        match aot_cache::deserialize_verified_component(engine, &cwasm) {
            Ok(component) => return Ok(component),
            Err(error) => {
                tracing::warn!(%error, "discarding unusable Wasmtime AOT cache entry");
            }
        }
    }

    #[cfg(feature = "wasm-cranelift")]
    {
        let component = Component::new(engine, bytes).map_err(|error| {
            crate::observation::wasm::EvidenceBoundary::new(
                &crate::observation::wasm::digest(bytes),
                None,
            )
            .failure(error, crate::observation::wasm::Phase::Compile)
        })?;
        if let (Some(store), Some(cache_key)) = (aot_store, key.as_ref()) {
            match component.serialize() {
                Ok(serialized) => store.store(cache_key, &serialized),
                Err(error) => {
                    tracing::warn!(%error, "failed to serialize Wasmtime component for AOT cache");
                }
            }
        }
        Ok(component)
    }

    #[cfg(not(feature = "wasm-cranelift"))]
    {
        let _ = bytes;
        Err(Error::Wasm(
            "Cranelift JIT is disabled in this AOT-only build and no valid precompiled .cwasm matched"
                .into(),
        ))
    }
}

fn get_or_compile_component(bytes: &[u8]) -> Result<(Engine, Component), Error> {
    use sha2::{Digest, Sha256};
    type ComponentCache = Mutex<VecDeque<([u8; 32], Component)>>;
    static COMPONENT_CACHE: OnceLock<ComponentCache> = OnceLock::new();

    let engine = shared_engine();
    let digest: [u8; 32] = Sha256::digest(bytes).into();

    let cache = COMPONENT_CACHE.get_or_init(|| Mutex::new(VecDeque::new()));
    // Loading is synchronous worker work. Serialize misses so concurrent catalog
    // and create requests cannot compile the same large component repeatedly.
    let mut guard = cache.lock().unwrap_or_else(|error| error.into_inner());
    if let Some(pos) = guard.iter().position(|(key, _)| *key == digest)
        && let Some((key, component)) = guard.remove(pos)
    {
        guard.push_back((key, component.clone()));
        return Ok((engine.clone(), component));
    }
    let aot_store = aot_cache::current_store();
    let component = compile_with_aot_store(engine, bytes, aot_store.as_ref())?;
    // Active sessions retain their own Component handle after cache eviction.
    if guard.len() >= COMPONENT_CACHE_CAPACITY {
        guard.pop_front();
    }
    guard.push_back((digest, component.clone()));
    Ok((engine.clone(), component))
}

/// Owns the exact compiled bytes, Host and selection, but no invocation authority.
/// Consuming the selection allows a single Resolve and optional projection.
/// Import adapters preserve source authority until the frozen ABI boundary.
#[derive(Clone, Debug)]
struct ImportFailure<E> {
    wire: E,
    authoritative: bool,
}
impl<E> ImportFailure<E> {
    fn local(wire: E) -> Self {
        Self {
            wire,
            authoritative: true,
        }
    }
    fn backend(wire: E) -> Self {
        Self {
            wire,
            authoritative: false,
        }
    }
}
// Raw native receipts never confer Runtime admission authority. Runtime-created
// failures must use local() explicitly before reaching the frozen ABI boundary.
impl<E> From<E> for ImportFailure<E> {
    fn from(wire: E) -> Self {
        Self::backend(wire)
    }
}
impl<E> std::ops::Deref for ImportFailure<E> {
    type Target = E;
    fn deref(&self) -> &E {
        &self.wire
    }
}
impl<E> std::ops::DerefMut for ImportFailure<E> {
    fn deref_mut(&mut self) -> &mut E {
        &mut self.wire
    }
}

impl Compiled {
    fn execution_failure(
        &self,
        boundary: &EvidenceBoundary,
        error: wasmtime::Error,
        phase: Phase,
    ) -> Error {
        boundary.execution_failure(error, phase, self.limits.timeout_ms)
    }

    fn preparation_output(
        &self,
        result: Result<String, String>,
        used: usize,
    ) -> Result<String, Error> {
        let bytes = match &result {
            Ok(value) | Err(value) => value.len(),
        };
        crate::budget::check(
            crate::LimitKind::ToolOutput,
            used.saturating_add(bytes),
            self.limits.max_output_bytes,
        )
        .map_err(|error| match error {
            Error::Limit(limit) => Error::Limit(limit.with_label("WASM response bytes")),
            error => error,
        })?;
        result.map_err(|error| Error::Wasm(error.chars().take(512).collect::<String>().into()))
    }

    fn discover(
        &self,
        selected: &microcrab_agent_types::catalog::AgentIdentity,
        mode: &str,
        bootstrap: &str,
        invocation: Option<ToolContext>,
    ) -> Result<(AgentInfo, usize), (Phase, Error)> {
        let mut phase = Phase::Instantiate;
        let cancellation = invocation
            .as_ref()
            .map(|ctx| ctx.cancellation.child_token())
            .unwrap_or_default();
        let runtime = invocation
            .as_ref()
            .map(|_| tokio::runtime::Handle::current());
        let scope = invocation.as_ref().map(|_| (String::new(), Value::Null));
        let host_info_json = if invocation.is_some() {
            Arc::new(self.host_info_json.as_ref().clone().and_then(|json| {
                let mut info: microcrab_agent_types::HostInfo =
                    serde_json::from_str(&json).map_err(|error| error.to_string())?;
                if !info.capabilities.iter().any(|cap| cap == "resolve.probes") {
                    info.capabilities.push("resolve.probes".into());
                    info.capabilities.sort_unstable();
                }
                serde_json::to_string(&info).map_err(|error| error.to_string())
            }))
        } else {
            self.host_info_json.clone()
        };
        self.run_with_instance(
            &mut None,
            host_info_json,
            cancellation,
            CancellationToken::new(),
            runtime.clone(),
            None,
            invocation,
            scope,
            |instance, boundary| {
                let bindings = &instance.bindings;
                let store = &mut instance.store;
                phase = Phase::Resolve;
                let result = run_async(runtime.as_ref(), async {
                    store
                        .run_concurrent(async |accessor| {
                            bindings
                                .essential
                                .call_resolve(
                                    accessor,
                                    selected.name.clone(),
                                    mode.to_owned(),
                                    bootstrap.to_owned(),
                                )
                                .await
                        })
                        .await
                })
                .and_then(|res| res)
                .map_err(|error| self.execution_failure(boundary, error, Phase::Resolve))?;
                let json = self.preparation_output(result, 0)?;
                let resolved: microcrab_agent_types::resolution::ResolvedAgent =
                    serde_json::from_str(&json)?;
                if &resolved.identity != selected || resolved.mode != mode {
                    return Err(Error::wasm(
                        "Resolved Agent or mode differs from the selected static identity",
                    ));
                }
                let mut used = json.len();
                let projection = if let Some(project) = bindings.project {
                    phase = Phase::ProjectTools;
                    let (result,) = run_async(runtime.as_ref(), async {
                        store
                            .run_concurrent(async |accessor| {
                                project.call_concurrent(accessor, ()).await
                            })
                            .await
                    })
                    .and_then(|res| res)
                    .map_err(|error| {
                        self.execution_failure(boundary, error, Phase::ProjectTools)
                    })?;
                    let projected = self.preparation_output(result, json.len())?;
                    used += projected.len();
                    Some(serde_json::from_str(&projected)?)
                } else {
                    None
                };
                resolved
                    .bind(selected, mode, projection)
                    .map(|agent| (agent, used))
                    .map_err(|reason| Error::Wasm(reason.into()))
            },
        )
        .map_err(|error| (phase, error))
    }

    fn list_slash_commands(
        &self,
        host_info_json: Arc<Result<String, String>>,
        binding: Option<SessionBinding>,
        cancellation: CancellationToken,
        runtime: tokio::runtime::Handle,
    ) -> Result<Vec<crate::SlashCommandSpec>, Error> {
        let mut ephemeral = None;
        self.run_with_instance(
            &mut ephemeral,
            host_info_json,
            cancellation,
            CancellationToken::new(),
            Some(runtime.clone()),
            binding,
            None,
            None,
            |instance, boundary| {
                let funcs =
                    instance.bindings.slash.clone().ok_or_else(|| {
                        Error::config("active Agent does not export slash commands")
                    })?;
                let store = &mut instance.store;
                store.data_mut().script_profile = script::ScriptProfile::Slash;
                store.data_mut().slash_read_only = true;
                store.data_mut().operation_calls_remaining = 0;
                let result = run_async(Some(&runtime), async {
                    store
                        .run_concurrent(async |accessor| {
                            slash_hooks::call_list_commands(&funcs, accessor).await
                        })
                        .await
                })
                .and_then(|res| res)
                .map_err(|err| self.execution_failure(boundary, err, Phase::Slash))?
                .map_err(|msg| Error::Wasm(msg.chars().take(512).collect::<String>().into()))?;
                slash_hooks::validate_catalog(result)
            },
        )
    }

    fn execute_slash_busy(
        &self,
        request: crate::SlashRequest,
        batch_facts: Option<crate::runtime::slash::SlashBatchFacts>,
        host_info_json: Arc<Result<String, String>>,
        binding: Option<SessionBinding>,
        cancellation: CancellationToken,
        runtime: tokio::runtime::Handle,
    ) -> Result<crate::SlashTurnDirective, Error> {
        let mut ephemeral = None;
        self.run_with_instance(
            &mut ephemeral,
            host_info_json,
            cancellation,
            CancellationToken::new(),
            Some(runtime.clone()),
            binding,
            None,
            None,
            |instance, boundary| {
                let funcs =
                    instance.bindings.slash.clone().ok_or_else(|| {
                        Error::config("active Agent does not export slash commands")
                    })?;
                let store = &mut instance.store;
                store.data_mut().script_profile = script::ScriptProfile::Slash;
                store.data_mut().slash_read_only = true;
                store.data_mut().slash_batch_facts = batch_facts;
                store.data_mut().operation_calls_remaining = 0;
                let result = run_async(Some(&runtime), async {
                    store
                        .run_concurrent(async |accessor| {
                            slash_hooks::call_execute_slash(&funcs, accessor, request).await
                        })
                        .await
                })
                .and_then(|res| res)
                .map_err(|err| self.execution_failure(boundary, err, Phase::Slash))?
                .map_err(|msg| Error::Wasm(msg.chars().take(512).collect::<String>().into()))?;
                Ok(result.into())
            },
        )
    }

    fn instantiate(
        &self,
        host_info_json: Arc<Result<String, String>>,
        cancellation: CancellationToken,
        epoch_cancellation: CancellationToken,
        deadline: Instant,
        runtime: Option<&tokio::runtime::Handle>,
        boundary: &crate::observation::wasm::EvidenceBoundary,
    ) -> Result<Instance, Error> {
        run_async(
            runtime,
            self.instantiate_async(
                host_info_json,
                cancellation,
                epoch_cancellation,
                deadline,
                runtime,
                boundary,
            ),
        )
    }

    async fn instantiate_async(
        &self,
        host_info_json: Arc<Result<String, String>>,
        cancellation: CancellationToken,
        epoch_cancellation: CancellationToken,
        deadline: Instant,
        runtime: Option<&tokio::runtime::Handle>,
        boundary: &crate::observation::wasm::EvidenceBoundary,
    ) -> Result<Instance, Error> {
        let mut store = Store::new(
            &self.engine,
            RuntimeState {
                limits: StoreLimitsBuilder::new()
                    .memory_size(self.limits.memory_bytes)
                    .memories(4)
                    .table_elements(4096)
                    .tables(16)
                    .instances(32)
                    .build(),
                host: self.host.clone(),
                fs_handles: Default::default(),
                binding: None,
                tool_context: None,
                operation_scope: None,
                references: None,
                framed_content: None,
                mutation_scope: None,
                round_snapshot: None,
                staged_round_vars: None,
                staged_wake: None,
                turn_completion_facts: None,
                slash_batch_facts: None,
                script_profile: self.script_profile,
                slash_read_only: false,
                borrowed_processes: HashSet::new(),
                admitted_process_scope: None,
                process_launch_uncertain: false,
                process_grants: HashMap::new(),
                private_process_grants: HashMap::new(),
                confinement_diagnostic: None,
                operation_cancelled: false,
                operation_diagnostic: None,
                operation_diagnostic_authoritative: false,
                known_write_committed: false,
                host_info_json,
                runtime: runtime.cloned(),
                runtime_persistent: runtime.cloned(),
                idle_background: false,
                cancellation,
                epoch_cancellation,
                deadline,
                max_input_bytes: self.limits.max_input_bytes,
                max_output_bytes: self.limits.max_output_bytes,
                operation_calls_remaining: 0,
                input_bytes_remaining: 0,
                output_bytes_remaining: 0,
                net_sockets: HashMap::new(),
                invocation_net_sockets: Vec::new(),
                net_listeners: HashMap::new(),
                invocation_net_listeners: Vec::new(),
                net_udp_sockets: HashMap::new(),
                invocation_net_udp_sockets: Vec::new(),
                active_stream_cancels: Vec::new(),
            },
        );
        store.limiter(|state| &mut state.limits);
        // Bound canonical ABI allocations before Host validation.
        store.set_hostcall_fuel(self.limits.max_output_bytes);
        store.set_epoch_deadline(1);
        // The callback outlives each invocation. Read the current call's state,
        // never capture the first call's deadline or cancellation token.
        store.epoch_deadline_callback(|context| {
            let state = context.data();
            if state.epoch_cancellation.is_cancelled()
                || (!state.idle_background && state.cancellation.is_cancelled())
            {
                Err(crate::observation::wasm::Stop::Cancelled.into())
            } else if !state.idle_background && Instant::now() >= state.deadline {
                Err(crate::observation::wasm::Stop::Deadline.into())
            } else {
                Ok(UpdateDeadline::Continue(1))
            }
        });
        let mut linker = Linker::new(&self.engine);
        if let Some(interfaces) = &self.framed {
            framed::link(&mut linker, &interfaces.tool_content)
                .map_err(|error| boundary.failure(error, Phase::Instantiate))?;
        }
        if self.session_script {
            script::link(&mut linker, microcrab_agent_wit::SESSION_INTERFACE)
                .map_err(|error| boundary.failure(error, Phase::Instantiate))?;
        }
        if self.host.is_some() {
            linker
                .instance(HOST_INFO_INTERFACE)
                .map_err(|error| {
                    boundary.failure(error, crate::observation::wasm::Phase::Instantiate)
                })?
                .func_wrap("host-info", host_info_import)
                .map_err(|error| {
                    boundary.failure(error, crate::observation::wasm::Phase::Instantiate)
                })?;
            host_process::add_to_linker(&mut linker).map_err(|error| {
                boundary.failure(error, crate::observation::wasm::Phase::Instantiate)
            })?;
            host_fs::add_to_linker(&mut linker).map_err(|error| {
                boundary.failure(error, crate::observation::wasm::Phase::Instantiate)
            })?;
            host_fs::add_async_to_linker(&mut linker).map_err(|error| {
                boundary.failure(error, crate::observation::wasm::Phase::Instantiate)
            })?;
            host_net::add_to_linker(&mut linker).map_err(|error| {
                boundary.failure(error, crate::observation::wasm::Phase::Instantiate)
            })?;
        }
        let component_instance = linker
            .instantiate_async(&mut store, &self.component)
            .await
            .map_err(|error| self.execution_failure(boundary, error, Phase::Instantiate))?;
        let bindings = GuestBindings::new(
            &mut store,
            &component_instance,
            self.framed.as_ref(),
            self.lifecycle_interface.as_deref(),
            self.round_interface.as_deref(),
            self.collaboration_interface.as_deref(),
            self.slash_interface.as_deref(),
        )
        .map_err(|error| self.execution_failure(boundary, error, Phase::Instantiate))?;
        Ok(Instance {
            store,
            component_instance,
            bindings,
            poisoned: false,
            failure_evidence: None,
            recovery_cleanup: None,
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Guest calls carry distinct execution and epoch cancellation plus independently optional Session capabilities"
    )]
    fn run_with_instance<T>(
        &self,
        cached: &mut Option<Instance>,
        host_info_json: Arc<Result<String, String>>,
        cancellation: CancellationToken,
        epoch_cancellation: CancellationToken,
        runtime: Option<tokio::runtime::Handle>,
        binding: Option<SessionBinding>,
        tool_context: Option<ToolContext>,
        operation_scope: Option<(String, Value)>,
        call: impl FnOnce(
            &mut Instance,
            &crate::observation::wasm::EvidenceBoundary,
        ) -> Result<T, Error>,
    ) -> Result<T, Error> {
        if cancellation.is_cancelled() || epoch_cancellation.is_cancelled() {
            return Err(Error::Cancelled);
        }
        if let Some(context) = &tool_context {
            context
                .ensure_admitted(Some(&self.admission_identity))
                .map_err(admission_error)?;
        }
        let boundary = crate::observation::wasm::EvidenceBoundary::new(
            &self.evidence_component,
            tool_context.as_ref(),
        );
        let deadline = Instant::now() + Duration::from_millis(self.limits.timeout_ms);
        // No ticker is retained while a store is idle.
        let _ticker = EpochTicker::start(self.engine.clone())?;
        if cached.is_none() {
            *cached = Some(self.instantiate(
                host_info_json,
                cancellation.clone(),
                epoch_cancellation.clone(),
                deadline,
                runtime.as_ref(),
                &boundary,
            )?);
        }
        let instance = cached
            .as_mut()
            .expect("successful initialization installs an instance");
        let scope = InvocationScope(instance);
        let state = scope.0.store.data_mut();
        {
            let runtime = state.runtime.clone();
            let mut deadline = state.deadline;
            let res = state.fs_handles.cleanup(runtime.as_ref(), &mut deadline);
            state.deadline = deadline;
            res?;
        }
        state.cancellation = cancellation.clone();
        state.epoch_cancellation = epoch_cancellation.clone();
        state.deadline = deadline;
        scope.0.store.set_epoch_deadline(1);
        // Component instantiation stays capability-free; explicit init receives its own admitted scope.
        let state = scope.0.store.data_mut();
        state.runtime = runtime;
        state.binding = binding;
        state.tool_context = tool_context;
        state.operation_scope = operation_scope;
        state.process_grants.clear();
        state.private_process_grants.clear();
        state.admitted_process_scope = None;
        state.process_launch_uncertain = false;
        state.borrowed_processes.clear();
        state.confinement_diagnostic = None;
        state.operation_cancelled = false;
        state.operation_diagnostic = None;
        state.operation_diagnostic_authoritative = false;
        state.known_write_committed = false;
        state.operation_calls_remaining = if state.tool_context.is_some() { 240 } else { 0 };
        state.input_bytes_remaining = self.limits.max_input_bytes;
        state.output_bytes_remaining = self.limits.max_output_bytes;
        scope
            .0
            .store
            .set_hostcall_fuel(self.limits.max_output_bytes);
        // Wasmtime 47 TypedFunc::call (used by bindgen) automatically runs
        // canonical post-return before returning the owned result to the host.
        let result = call(scope.0, &boundary);
        scope.0.failure_evidence = result.as_ref().err().and_then(FailureEvidence::from_error);
        if scope.0.failure_evidence.is_some() {
            scope.0.poisoned = true;
            // File and prepared output owners are registered independently of
            // the Store. Let the retiring slot join those owners after fencing
            // driver reentry and dropping InvocationScope, never under a guest wait.
            if scope
                .0
                .store
                .data()
                .tool_context
                .as_ref()
                .is_some_and(|context| context.subject.is_tool())
            {
                scope.0.recovery_cleanup = RecoveryCleanup::capture(scope.0.store.data());
                if scope.0.recovery_cleanup.is_some() {
                    if epoch_cancellation.is_cancelled()
                        || (cancellation.is_cancelled()
                            && !scope.0.store.data().has_mutation_outcome())
                    {
                        return Err(Error::Cancelled);
                    }
                    return result;
                }
            }
        }
        // Cleanup is independent of caller cancellation and must settle before ready.
        let fs_cleanup = {
            let state = scope.0.store.data_mut();
            let runtime = state.runtime.clone();
            let mut deadline = state.deadline;
            let res = state.fs_handles.cleanup(runtime.as_ref(), &mut deadline);
            state.deadline = deadline;
            res
        };
        let processes_cleanup = lifecycle::cleanup_init_processes(scope.0.store.data_mut());
        let cleanup = fs_cleanup.and(processes_cleanup);
        let cleanup_succeeded = cleanup.is_ok();
        let result = match (result, cleanup) {
            (_, Err(error)) | (Err(error), Ok(())) => Err(error),
            (Ok(value), Ok(())) => Ok(value),
        };
        scope.0.failure_evidence = result.as_ref().err().and_then(FailureEvidence::from_error);
        scope.0.poisoned =
            scope.0.failure_evidence.is_some() || matches!(&result, Err(Error::Wasm(_)));
        if epoch_cancellation.is_cancelled()
            || (cancellation.is_cancelled() && !scope.0.store.data().has_mutation_outcome())
        {
            return Err(Error::Cancelled);
        }
        let state = scope.0.store.data();
        if state.operation_scope.is_some()
            && state.operation_cancelled
            && !state.has_mutation_outcome()
        {
            return Err(Error::Cancelled);
        }

        if Instant::now() >= state.deadline {
            use crate::observation::diagnostics::{
                DiagnosticCode, DiagnosticLayer, DiagnosticPhase, ToolDiagnostic, WasmFailure,
            };
            // Keep evidence from a real engine failure. A deadline detected
            // after a successful engine return leaves the instance reusable.
            if scope.0.poisoned
                && let Err(error) = result
            {
                return Err(error);
            }
            let mut diagnostic = ToolDiagnostic::new(
                DiagnosticCode::Timeout,
                DiagnosticLayer::Runtime,
                DiagnosticPhase::GuestExecution,
            );
            diagnostic.wasm_failure = Some(WasmFailure::WallDeadline {
                wall_timeout_ms: Some(self.limits.timeout_ms),
            });
            diagnostic.effective_timeout_ms = Some(self.limits.timeout_ms);
            return Err(Error::diagnostic(diagnostic));
        }
        if cleanup_succeeded && let Some(error) = state.confinement_failure() {
            return Err(error);
        }
        // Cleanup failures remain primary even when a preceding guest import
        // supplied a precise path rejection; they describe unsettled resources.
        if cleanup_succeeded
            && !(state.has_mutation_outcome() && result.is_ok())
            && !scope.0.poisoned
            && let Some((diagnostic, _)) = &state.operation_diagnostic
            // A concrete cause is diagnostic evidence, not authority to replace
            // a guest-handled Final result. Path confinement remains authoritative.
            && (result.is_err() || state.operation_diagnostic_authoritative
                || diagnostic.code
                    == crate::observation::diagnostics::DiagnosticCode::PathOutsideRoot)
            && (diagnostic.reason.is_some()
                || diagnostic.code
                    == crate::observation::diagnostics::DiagnosticCode::PathOutsideRoot)
        {
            let mut diagnostic = diagnostic.clone();
            // A rejected import proves only that operation did not start. Earlier
            // guest imports may have committed writes or other external effects.
            if state.known_write_committed {
                diagnostic.effects = crate::observation::diagnostics::EffectKnowledge::Committed;
            }
            return Err(Error::diagnostic(diagnostic));
        }
        result
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use serde_json::json;

    pub(in crate::runtime::wasm) fn runtime_state(invoked: bool) -> RuntimeState {
        let mut snapshot = crate::SessionState::new(crate::Limits::default());
        snapshot.epoch_id = 7;
        snapshot.turn_id = Some(8);
        snapshot.round_id = Some(9);
        let mut invocation = ToolContext::detached(snapshot, Default::default());
        invocation.call_id = "host-call".into();
        crate::runtime::wasm::test_admission::admit(&mut invocation, None);
        RuntimeState {
            limits: wasmtime::StoreLimitsBuilder::new().build(),
            host: None,
            fs_handles: Default::default(),
            borrowed_processes: Default::default(),
            admitted_process_scope: None,
            process_launch_uncertain: false,
            process_grants: Default::default(),
            private_process_grants: Default::default(),
            binding: None,
            tool_context: invoked.then_some(invocation),
            operation_scope: invoked.then(|| ("read".into(), json!({"path": "allowed"}))),
            references: None,
            framed_content: None,
            mutation_scope: None,
            round_snapshot: None,
            staged_round_vars: None,
            staged_wake: None,
            turn_completion_facts: None,
            slash_batch_facts: None,
            script_profile: crate::runtime::wasm::script::ScriptProfile::Standard,
            slash_read_only: false,
            confinement_diagnostic: None,
            operation_cancelled: false,
            operation_diagnostic: None,
            operation_diagnostic_authoritative: false,
            known_write_committed: false,
            host_info_json: Arc::new(Err("unavailable".into())),
            runtime: None,
            runtime_persistent: None,
            idle_background: false,
            cancellation: Default::default(),
            net_sockets: Default::default(),
            invocation_net_sockets: Vec::new(),
            net_listeners: Default::default(),
            invocation_net_listeners: Vec::new(),
            net_udp_sockets: Default::default(),
            invocation_net_udp_sockets: Vec::new(),
            active_stream_cancels: Vec::new(),
            epoch_cancellation: Default::default(),
            deadline: Instant::now() + std::time::Duration::from_secs(10),
            max_input_bytes: 1024,
            max_output_bytes: 1024,
            operation_calls_remaining: if invoked { 16 } else { 0 },
            input_bytes_remaining: 1024,
            output_bytes_remaining: 1024,
        }
    }

    struct DummyProbeHost;
    impl microcrab_host_api::ProcessApi for DummyProbeHost {}
    impl microcrab_host_api::FsApi for DummyProbeHost {}
    impl microcrab_host_api::NetApi for DummyProbeHost {}
    impl microcrab_host_api::ShellApi for DummyProbeHost {}
    impl microcrab_host_api::HostAPI for DummyProbeHost {}
    impl microcrab_host_api::Host for DummyProbeHost {}

    #[test]
    fn probe_reports_compile_failed_and_size_exceeded() {
        let host = Arc::new(DummyProbeHost);
        let invalid =
            WasmAgent::probe(b"not-a-wasm-component", WasmLimits::default(), host.clone());
        assert!(!invalid.healthy);
        assert_eq!(invalid.failure_phase.as_deref(), Some("compile"));
        assert_eq!(invalid.failure_code.as_deref(), Some("compile_failed"));
        assert!(!invalid.digest.is_empty());

        let tiny_limit = WasmLimits {
            max_component_bytes: 4,
            ..WasmLimits::default()
        };
        let too_large = WasmAgent::probe(b"\0asm\x01\0\0\0extra", tiny_limit, host);
        assert!(!too_large.healthy);
        assert_eq!(too_large.failure_phase.as_deref(), Some("size"));
        assert_eq!(too_large.failure_code.as_deref(), Some("size_exceeded"));
    }

    #[test]
    fn shared_epoch_ticker_tracks_active_guards_and_stops_when_idle() {
        let mut config = Config::new();
        config.epoch_interruption(true);
        let engine = Engine::new(&config).unwrap();
        let mut store = Store::new(&engine, ());
        store.set_epoch_deadline(1);
        store.epoch_deadline_callback(|_| Err(wasmtime::Error::msg("tick")));

        let guard_a = EpochTicker::start(engine.clone()).unwrap();
        let guard_b = EpochTicker::start(engine.clone()).unwrap();
        {
            let g = EpochHub::global().state.lock().unwrap();
            let count = g
                .active
                .iter()
                .find(|(e, _)| Engine::same(e, &engine))
                .map(|(_, c)| *c);
            assert_eq!(count, Some(2));
        }

        // Drop one guard: engine must remain active with refcount 1.
        drop(guard_a);
        {
            let g = EpochHub::global().state.lock().unwrap();
            let count = g
                .active
                .iter()
                .find(|(e, _)| Engine::same(e, &engine))
                .map(|(_, c)| *c);
            assert_eq!(count, Some(1));
        }

        // Prove the shared ticker interrupts a looping guest via epoch increment.
        let wasm = wat::parse_str(r#"(module (func (export "spin") (loop br 0)))"#).unwrap();
        let module = wasmtime::Module::new(&engine, wasm).unwrap();
        let instance = wasmtime::Instance::new(&mut store, &module, &[]).unwrap();
        let spin = instance
            .get_typed_func::<(), ()>(&mut store, "spin")
            .unwrap();
        assert!(
            spin.call(&mut store, ()).is_err(),
            "shared epoch ticker must interrupt looping guest"
        );

        // Drop final guard: engine must be removed so idle hub parks with zero wakeups.
        drop(guard_b);
        {
            let g = EpochHub::global().state.lock().unwrap();
            assert!(
                !g.active.iter().any(|(e, _)| Engine::same(e, &engine)),
                "dropped guards must deregister engine"
            );
        }
    }
}
