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
mod references;
mod stream_job;
#[cfg(test)]
mod cleanup_tests;
mod communication;
mod epoch;
mod framed;
mod host_fs;
mod host_net;
mod host_process;
mod lifecycle;
pub(crate) mod lifecycle_hooks;
pub(crate) mod mutation_scope;
pub(crate) mod mutation_travel;
#[cfg(test)]
mod media_tests;
#[cfg(test)]
mod zig_async_probe_tests;
pub use lifecycle::AgentLifecycle;
pub(crate) use mutation_scope::{MutationOwner, MutationScope};
mod output;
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
use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;
use wasmtime::component::{Accessor, Component, Linker, TypedFunc, types::ComponentItem};
use wasmtime::{Config, Engine, Store, StoreLimits, StoreLimitsBuilder, UpdateDeadline};

include!(concat!(env!("OUT_DIR"), "/runtime-bindings.rs"));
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

#[derive(Clone, Copy)]
enum AgentAbi {
    Current,
    Legacy,
}

impl AgentAbi {
    const LEGACY_TYPES: &'static str = "microcrab:session/types@0.5.0";
    const LEGACY_SESSION: &'static str = "microcrab:session/session@0.5.0";
    const LEGACY_MUTATION: &'static str = "microcrab:agent/mutation@0.10.0";

    fn types(self) -> &'static str {
        match self {
            Self::Current => SESSION_TYPES_INTERFACE,
            Self::Legacy => Self::LEGACY_TYPES,
        }
    }

    fn session(self) -> &'static str {
        match self {
            Self::Current => microcrab_agent_wit::SESSION_INTERFACE,
            Self::Legacy => Self::LEGACY_SESSION,
        }
    }

    fn mutation(self) -> &'static str {
        match self {
            Self::Current => microcrab_agent_wit::MUTATION_INTERFACE,
            Self::Legacy => Self::LEGACY_MUTATION,
        }
    }
}

struct GuestBindings {
    inline: InlineBindings,
    framed: Option<framed::Invoke>,
    lifecycle: Option<lifecycle_hooks::OnEventFunc>,
}

enum InlineBindings {
    Current(Runtime),
    Legacy {
        describe: TypedFunc<(), (Result<String, String>,)>,
        init: TypedFunc<(), (InitResult,)>,
        invoke: TypedFunc<(String, String), (Result<output::LegacyToolOutput, AbiToolFailure>,)>,
    },
}

use microcrab::session0_6_0::types::{ToolFailure as AbiToolFailure, ToolOutput as AbiToolOutput};

impl GuestBindings {
    fn new(
        store: &mut Store<RuntimeState>,
        instance: &wasmtime::component::Instance,
        abi: AgentAbi,
        framed_invoke: bool,
        has_lifecycle: bool,
    ) -> wasmtime::Result<Self> {
        let inline = match abi {
            AgentAbi::Current => InlineBindings::Current(Runtime::new(&mut *store, instance)?),
            AgentAbi::Legacy => InlineBindings::Legacy {
                describe: instance.get_typed_func(&mut *store, "describe")?,
                init: instance.get_typed_func(&mut *store, "init")?,
                invoke: instance.get_typed_func(&mut *store, "invoke")?,
            },
        };
        let framed = framed_invoke.then(|| framed::bind(store, instance)).transpose()?;
        let lifecycle = has_lifecycle
            .then(|| lifecycle_hooks::bind(store, instance))
            .transpose()?;
        Ok(Self {
            inline,
            framed,
            lifecycle,
        })
    }

    async fn call_describe(&self, accessor: &Accessor<RuntimeState>) -> wasmtime::Result<Result<String, String>> {
        match &self.inline {
            InlineBindings::Current(bindings) => bindings.call_describe(accessor).await,
            InlineBindings::Legacy { describe, .. } => describe.call_concurrent(accessor, ()).await.map(|(result,)| result),
        }
    }

    async fn call_init(&self, accessor: &Accessor<RuntimeState>) -> wasmtime::Result<InitResult> {
        match &self.inline {
            InlineBindings::Current(bindings) => bindings.call_init(accessor).await,
            InlineBindings::Legacy { init, .. } => init.call_concurrent(accessor, ()).await.map(|(result,)| result),
        }
    }

    async fn call_invoke(&self, accessor: &Accessor<RuntimeState>, name: String, arguments: String) -> wasmtime::Result<Result<AbiToolOutput, AbiToolFailure>> {
        match &self.inline {
            InlineBindings::Current(bindings) => bindings.call_invoke(accessor, name, arguments).await,
            InlineBindings::Legacy { invoke, .. } => invoke.call_concurrent(accessor, (name, arguments)).await.map(|(result,)| result.map(Into::into)),
        }
    }
}

struct Compiled {
    engine: Engine,
    component: Component,
    abi: AgentAbi,
    framed_invoke: bool,
    limits: WasmLimits,
    host: Option<Arc<dyn Host>>,
    host_info_json: Result<String, String>,
    session_script: bool,
    script_profile: script::ScriptProfile,
    evidence_component: String,
    // Unique registered component/Host binding; code hashes are descriptive only.
    admission_identity: String,
    owned_tool_names: std::sync::OnceLock<std::collections::BTreeSet<String>>,
    glob_paths_linked: bool,
    mutation_travel: bool,
    has_lifecycle: bool,
    lifecycle_subscriptions:
        std::sync::OnceLock<HashMap<String, Vec<microcrab_agent_types::LifecycleEventKind>>>,
}

/// An immutable agent catalog. Cloned tool handles share compiled code and Host;
/// Session managers own epoch instances and direct invocations use fresh stores.
pub struct WasmAgent {
    agents: Vec<AgentInfo>,
    modes: Vec<String>,
    tools: Vec<Arc<dyn Tool>>,
    mutation_travel: bool,
    has_lifecycle: bool,
}
/// Structured read-only probe report for uploaded or shared Agent WASM components.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WasmProbeReport {
    pub healthy: bool,
    pub digest: String,
    pub bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abi_version: Option<String>,
    #[serde(default)]
    pub declared_imports: Vec<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub agents: Vec<AgentInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_phase: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

impl WasmAgent {
    /// Load administrator-provisioned bytes and discover the catalog without
    /// executing Host capabilities. Callers may run this synchronous work on a
    /// worker; no Tokio runtime is needed.
    pub fn load(bytes: &[u8], limits: WasmLimits, host: Arc<dyn Host>) -> Result<Self, Error> {
        inspect_component(bytes, limits, host)
            .map(|inspected| inspected.agent)
            .map_err(|failure| failure.error)
    }

    /// Read-only bounded probe inspecting component compilation, WIT imports,
    /// linker instantiation, and `describe()` catalog without calling `init()`.
    pub fn probe(bytes: &[u8], limits: WasmLimits, host: Arc<dyn Host>) -> WasmProbeReport {
        let digest = crate::observation::wasm::digest(bytes);
        match inspect_component(bytes, limits, host) {
            Ok(inspected) => WasmProbeReport {
                healthy: true,
                digest,
                bytes: bytes.len(),
                abi_version: Some(inspected.abi_version),
                declared_imports: inspected.declared_imports,
                capabilities: inspected.capabilities,
                agents: inspected.agent.agents,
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

    pub fn agents(&self) -> &[AgentInfo] {
        &self.agents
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

struct CachedComponent {
    bytes: Vec<u8>,
    component: Component,
}

fn get_or_compile_component(bytes: &[u8]) -> Result<(Engine, Component), Error> {
    static SHARED_ENGINE: OnceLock<Engine> = OnceLock::new();
    static COMPONENT_CACHE: OnceLock<Mutex<HashMap<u64, CachedComponent>>> = OnceLock::new();

    let engine = SHARED_ENGINE.get_or_init(|| {
        let mut config = Config::new();
        config
            .wasm_component_model(true)
            .wasm_component_model_async(true)
            .wasm_component_model_async_stackful(true)
            .epoch_interruption(true);
        Engine::new(&config).expect("valid wasmtime config")
    });

    let mut hasher = DefaultHasher::new();
    bytes.hash(&mut hasher);
    let hash = hasher.finish();

    let cache = COMPONENT_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    // Loading is synchronous worker work. Serialize misses so concurrent catalog
    // and create requests cannot compile the same large component repeatedly.
    let mut guard = cache.lock().unwrap_or_else(|error| error.into_inner());
    if let Some(cached) = guard.get(&hash)
        && cached.bytes.as_slice() == bytes
    {
        return Ok((engine.clone(), cached.component.clone()));
    }
    let component = Component::new(engine, bytes).map_err(|error| {
        crate::observation::wasm::EvidenceBoundary::new(
            &crate::observation::wasm::digest(bytes),
            None,
        )
        .failure(error, crate::observation::wasm::Phase::Compile)
    })?;
    // Active sessions retain their own component Arc after cache eviction.
    if guard.len() >= 8
        && let Some(oldest_key) = guard.keys().next().copied()
    {
        guard.remove(&oldest_key);
    }
    guard.insert(
        hash,
        CachedComponent {
            bytes: bytes.to_vec(),
            component: component.clone(),
        },
    );
    Ok((engine.clone(), component))
}

struct InspectedComponent {
    agent: WasmAgent,
    abi_version: String,
    declared_imports: Vec<String>,
    capabilities: Vec<String>,
}

struct ProbeFailure {
    error: Error,
    phase: &'static str,
    code: &'static str,
    abi_version: Option<String>,
    declared_imports: Vec<String>,
    capabilities: Vec<String>,
    diagnostic: String,
}

impl ProbeFailure {
    fn simple(phase: &'static str, code: &'static str, error: Error) -> Box<Self> {
        let diagnostic = error.diagnostic_reason();
        Box::new(Self {
            error,
            phase,
            code,
            abi_version: None,
            declared_imports: Vec::new(),
            capabilities: Vec::new(),
            diagnostic,
        })
    }

    fn detailed(
        phase: &'static str,
        code: &'static str,
        error: Error,
        abi_version: &str,
        declared_imports: &[String],
        capabilities: &[String],
    ) -> Box<Self> {
        Box::new(Self {
            diagnostic: error.diagnostic_reason(),
            error,
            phase,
            code,
            abi_version: Some(abi_version.to_owned()),
            declared_imports: declared_imports.to_vec(),
            capabilities: capabilities.to_vec(),
        })
    }
}

fn inspect_component(
    bytes: &[u8],
    limits: WasmLimits,
    host: Arc<dyn Host>,
) -> Result<InspectedComponent, Box<ProbeFailure>> {
    limits
        .validate()
        .map_err(|err| ProbeFailure::simple("size", "size_exceeded", err))?;
    crate::budget::check(
        crate::LimitKind::WasmBytes,
        bytes.len(),
        limits.max_component_bytes,
    )
    .map_err(|error| match error {
        Error::Limit(limit) => Error::Limit(limit.with_label("WASM artifact bytes")),
        error => error,
    })
    .map_err(|err| ProbeFailure::simple("size", "size_exceeded", err))?;
    let evidence_component = crate::observation::wasm::digest(bytes);
    let (engine, component) = get_or_compile_component(bytes)
        .map_err(|err| ProbeFailure::simple("compile", "compile_failed", err))?;
    let component_type = component.component_type();
    match component_type.get_export(&engine, "describe").map(|item| item.ty) {
        Some(ComponentItem::ComponentFunc(func))
            if !func.async_() && func.params().len() == 0 && func.results().len() == 1 => {}
        _ => {
            return Err(ProbeFailure::simple(
                "abi",
                "unsupported_abi",
                Error::wasm(
                    "unsupported Agent ABI: required zero-argument describe export (0.11.0)",
                ),
            ));
        }
    }
    match component_type.get_export(&engine, "init").map(|item| item.ty) {
        Some(ComponentItem::ComponentFunc(func))
            if func.async_() && func.params().len() == 0 && func.results().len() == 1 => {}
        _ => {
            return Err(ProbeFailure::simple(
                "abi",
                "unsupported_abi",
                Error::wasm(
                    "unsupported Agent ABI: required async init export is absent (expected 0.11.0)",
                ),
            ));
        }
    }
    match component_type.get_export(&engine, "invoke").map(|item| item.ty) {
        Some(ComponentItem::ComponentFunc(func))
            if func.async_() && func.params().len() == 2 && func.results().len() == 1 => {}
        _ => {
            return Err(ProbeFailure::simple(
                "abi",
                "unsupported_abi",
                Error::wasm(
                    "unsupported Agent ABI: required async invoke export is absent (expected 0.11.0)",
                ),
            ));
        }
    }
    let abi = if component_type.imports(&engine).any(|(name, _)| name == AgentAbi::LEGACY_TYPES) {
        AgentAbi::Legacy
    } else {
        AgentAbi::Current
    };
    let abi_version = match abi {
        AgentAbi::Legacy => "0.11.0".to_owned(),
        AgentAbi::Current => "0.11.1".to_owned(),
    };
    let declared_imports: Vec<String> = component_type
        .imports(&engine)
        .map(|(name, _)| name.to_owned())
        .collect();
    let framed_invoke = framed::discover(&component_type, &engine)
        .map_err(|err| ProbeFailure::detailed("abi", "unsupported_abi", err, &abi_version, &declared_imports, &[]))?;
    let mutation_travel =
        mutation_travel::discover(&component_type, &engine, abi.mutation()).map_err(|err| {
            ProbeFailure::detailed("abi", "unsupported_abi", err, &abi_version, &declared_imports, &[])
        })?;
    let has_lifecycle = lifecycle_hooks::discover(&component_type, &engine)
        .map_err(|err| ProbeFailure::detailed("abi", "unsupported_abi", err, &abi_version, &declared_imports, &[]))?;
    let mut capabilities = Vec::new();
    let mut linked_operations = HashSet::new();
    let mut host_info_linked = false;
    let mut has_process02 = false;
    let mut glob_paths_linked = false;
    for (name, import) in component_type.imports(&engine) {
        if name == microcrab_agent_wit::TOOL_CONTENT_INTERFACE && framed_invoke {
            continue;
        }
        if name == HOST_INFO_INTERFACE {
            host_info_linked = true;
        } else if name.starts_with("microcrab:agent/") {
            let err = Error::wasm(
                "unsupported Agent ABI: execution requires 0.11.0; historical Component pins must be migrated explicitly",
            );
            return Err(ProbeFailure::detailed(
                "abi",
                "unsupported_abi",
                err,
                &abi_version,
                &declared_imports,
                &capabilities,
            ));
        }
        let owner = match name {
            HOST_INFO_INTERFACE | "microcrab:host/types@0.2.0" => None,
            name if name == abi.types() => None,
            HOST_PROCESS_INTERFACE => {
                has_process02 = true;
                Some("process02")
            }
            HOST_FS_INTERFACE => Some("fs02"),
            HOST_FS_ASYNC_INTERFACE => Some("fs_async02"),
            HOST_NET_INTERFACE => Some("net02"),
            "tool-output" | "tool-failure" | "init-result" | "init-error"
                if matches!(&import.ty, ComponentItem::Type(_)) =>
            {
                None
            }
            name if name == abi.session() && script::valid_import(name, &import.ty, &engine) => None,
            _ => {
                let err = Error::wasm(
                    "unsupported component import; only current explicitly supported agent/Host/Session interfaces are allowed; WASI is disabled",
                );
                return Err(ProbeFailure::detailed(
                    "imports",
                    "unsupported_import",
                    err,
                    &abi_version,
                    &declared_imports,
                    &capabilities,
                ));
            }
        };
        if let (Some(owner), ComponentItem::ComponentInstance(interface)) = (owner, import.ty) {
            for (function, export) in interface.exports(&engine) {
                if !matches!(export.ty, ComponentItem::ComponentFunc(_)) {
                    continue;
                }
                if owner == "process02" {
                    let native_function = match function {
                        "read-stdout" => "stdout",
                        "read-stderr" => "stderr",
                        "wait-for-state" => "status",
                        other => other,
                    };
                    let operation = format!("process.{native_function}");
                    if host.supports(&operation)
                        && host_process::supported_operation(&operation)
                        && (function != "wait-for-state" || host.supports("process.watch"))
                    {
                        linked_operations.insert(format!("process.{function}"));
                        capabilities.push(operation);
                    }
                    continue;
                }
                if owner == "fs02" || owner == "fs_async02" {
                    let operation = format!("filesystem.{function}");
                    let supported = if owner == "fs_async02" {
                        host_fs::supported_async_operation(&operation)
                    } else {
                        host_fs::supported_operation(&operation)
                    };
                    if host.supports(&operation) && supported {
                        if function == "list" {
                            glob_paths_linked = true;
                        }
                        let prefix = if owner == "fs_async02" { "fs-async" } else { "fs" };
                        linked_operations.insert(format!("{prefix}.{function}"));
                        capabilities.push("fs".into());
                        capabilities.push(operation);
                    }
                    continue;
                }
                if owner == "net02" {
                    let operation = format!("net.{function}");
                    let backend_operation = if function == "wait-for-receive-timeout" {
                        "net.read"
                    } else {
                        operation.as_str()
                    };
                    if host.supports(backend_operation) && host_net::supported_operation(&operation) {
                        linked_operations.insert(format!("net.{function}"));
                        capabilities.push("net".into());
                        capabilities.push(operation);
                    }
                    continue;
                }
            }
        }
    }
    if !host_info_linked {
        let err = Error::wasm(
            "unsupported Agent ABI: missing 0.2.0 host-info interface; historical Component pins must be migrated explicitly",
        );
        return Err(ProbeFailure::detailed(
            "imports",
            "unsupported_import",
            err,
            &abi_version,
            &declared_imports,
            &capabilities,
        ));
    }
    if has_process02 {
        if [
            "process.spawn",
            "process.wait-for-state",
            "process.read-stdout",
            "process.read-stderr",
            "process.release",
        ]
        .iter()
        .all(|op| linked_operations.contains(*op))
        {
            capabilities.push("process".into());
        }
        if linked_operations.contains("process.spawn")
            && host_process::private_process_supported(host.as_ref())
        {
            capabilities.push("process.private".into());
        }
    }
    capabilities.sort_unstable();
    capabilities.dedup();
    let reported_capabilities = capabilities.clone();
    let host_info_json = host
        .info()
        .map(|mut info| {
            // Actual import linkage and supported Runtime mappings own availability.
            info.capabilities = capabilities;
            use microcrab_agent_types::{HostFeatures, HostResources};
            let features = host.capabilities();
            info.resources = Some(HostResources {
                platform: match host.platform() {
                    microcrab_host_api::Platform::Linux => "linux",
                    microcrab_host_api::Platform::MacOS => "macos",
                    microcrab_host_api::Platform::Windows => "windows",
                    microcrab_host_api::Platform::Other => "other",
                }
                .into(),
                features: HostFeatures {
                    process_pty: features.process_pty,
                    process_kill_tree: features.process_kill_tree,
                    fs_watch: features.fs_watch,
                    fs_symlink: features.fs_symlink,
                    net_listen: features.net_listen,
                    net_udp: features.net_udp,
                },
            });
            info
        })
        .map_err(|error| format!("Host info: {error}"))
        .and_then(|info| serde_json::to_string(&info).map_err(|error| error.to_string()));
    if let Ok(json) = &host_info_json {
        crate::budget::check(
            crate::LimitKind::WasmBytes,
            json.len(),
            limits.max_input_bytes.min(limits.max_output_bytes),
        )
        .map_err(|error| match error {
            Error::Limit(limit) => Error::Limit(limit.with_label("WASM Host info bytes")),
            error => error,
        })
        .map_err(|err| {
            ProbeFailure::detailed(
                "instantiate",
                "instantiate_failed",
                err,
                &abi_version,
                &declared_imports,
                &reported_capabilities,
            )
        })?;
    }
    static NEXT_ADMISSION_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let admission_id = NEXT_ADMISSION_ID
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
            value.checked_add(1)
        })
        .map_err(|_| {
            ProbeFailure::detailed(
                "instantiate",
                "instantiate_failed",
                Error::wasm("component admission identities exhausted"),
                &abi_version,
                &declared_imports,
                &reported_capabilities,
            )
        })?;
    let session_script = component_type
        .imports(&engine)
        .any(|(name, _)| name == abi.session());
    let script_profile = script::ScriptProfile::Standard;
    let compiled = Arc::new(Compiled {
        engine,
        component,
        abi,
        framed_invoke,
        limits,
        host: Some(host),
        host_info_json,
        session_script,
        script_profile,
        evidence_component,
        admission_identity: format!("wasm-instance:{admission_id}"),
        owned_tool_names: std::sync::OnceLock::new(),
        glob_paths_linked,
        mutation_travel,
        has_lifecycle,
        lifecycle_subscriptions: std::sync::OnceLock::new(),
    });
    let catalog = compiled.discover().map_err(|err| {
        let (phase, code) = match &err {
            Error::Diagnostic(diag)
                if diag.layer == crate::observation::diagnostics::DiagnosticLayer::Runtime
                    && diag.phase == crate::observation::diagnostics::DiagnosticPhase::Unknown =>
            {
                if diag.wasm_failure.is_none() {
                    ("instantiate", "incompatible_wit")
                } else {
                    ("instantiate", "instantiate_failed")
                }
            }
            _ => ("describe", "describe_failed"),
        };
        ProbeFailure::detailed(
            phase,
            code,
            err,
            &abi_version,
            &declared_imports,
            &reported_capabilities,
        )
    })?;
    compiled
        .host_info_json
        .as_ref()
        .map_err(|error| {
            ProbeFailure::detailed(
                "instantiate",
                "instantiate_failed",
                Error::Wasm(error.clone().into()),
                &abi_version,
                &declared_imports,
                &reported_capabilities,
            )
        })?;
    let agents: Vec<AgentInfo> = match abi {
        AgentAbi::Current => serde_json::from_str(&catalog),
        AgentAbi::Legacy => {
            let mut rows: Vec<serde_json::Map<String, Value>> =
                serde_json::from_str(&catalog).map_err(|err| {
                    ProbeFailure::detailed(
                        "validate",
                        "invalid_catalog",
                        Error::from(err),
                        &abi_version,
                        &declared_imports,
                        &reported_capabilities,
                    )
                })?;
            rows.iter_mut().for_each(|row| {
                row.remove("tool_media_output_bytes");
            });
            serde_json::to_value(rows).and_then(serde_json::from_value)
        }
    }
    .map_err(|err| {
        ProbeFailure::detailed(
            "validate",
            "invalid_catalog",
            Error::from(err),
            &abi_version,
            &declared_imports,
            &reported_capabilities,
        )
    })?;
    validate_agents(&agents, has_lifecycle).map_err(|err| {
        ProbeFailure::detailed(
            "validate",
            "invalid_catalog",
            err,
            &abi_version,
            &declared_imports,
            &reported_capabilities,
        )
    })?;
    let subscriptions: HashMap<String, Vec<microcrab_agent_types::LifecycleEventKind>> = agents
        .iter()
        .filter(|agent| !agent.lifecycle_events.is_empty())
        .map(|agent| (agent.name.clone(), agent.lifecycle_events.clone()))
        .collect();
    let _ = compiled.lifecycle_subscriptions.set(subscriptions);
    let definitions: Vec<ToolDefinition> = agents
        .iter()
        .flat_map(|agent| agent.tools.iter().cloned())
        .collect();
    let mut modes = Vec::new();
    for agent in &agents {
        for mode in &agent.modes {
            if !modes.contains(&mode.name) {
                modes.push(mode.name.clone());
            }
        }
    }
    // A valid agent can expose no Host tools (for example Chat Only). External
    // tools retain their own registration and admission; catalog limits still apply.
    if definitions.len() > 128 {
        return Err(ProbeFailure::detailed(
            "validate",
            "invalid_catalog",
            Error::wasm("catalog must contain at most 128 tools"),
            &abi_version,
            &declared_imports,
            &reported_capabilities,
        ));
    }
    let mut names = HashSet::new();
    for definition in &definitions {
        if definition.name.is_empty()
            || definition.name.len() > 64
            || !definition
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            || !names.insert(definition.name.clone())
        {
            return Err(ProbeFailure::detailed(
                "validate",
                "invalid_catalog",
                Error::wasm("invalid or duplicate catalog tool name"),
                &abi_version,
                &declared_imports,
                &reported_capabilities,
            ));
        }
    }
    let _ = compiled
        .owned_tool_names
        .set(names.into_iter().collect());
    for definition in &definitions {
        if definition.parameters.get("type").and_then(Value::as_str) != Some("object") {
            return Err(ProbeFailure::detailed(
                "validate",
                "invalid_catalog",
                Error::wasm("tool parameters must declare type object"),
                &abi_version,
                &declared_imports,
                &reported_capabilities,
            ));
        }
        jsonschema::validator_for(&definition.parameters).map_err(|e| {
            ProbeFailure::detailed(
                "validate",
                "invalid_catalog",
                Error::Wasm(
                    format!(
                        "invalid tool schema: {}",
                        microcrab_protocol::diagnostic::describe(&e.masked(), 1800)
                    )
                    .into(),
                ),
                &abi_version,
                &declared_imports,
                &reported_capabilities,
            )
        })?;
    }
    let tools = definitions
        .into_iter()
        .map(|definition| {
            Arc::new(WasmTool {
                compiled: compiled.clone(),
                definition,
            }) as Arc<dyn Tool>
        })
        .collect();
    Ok(InspectedComponent {
        agent: WasmAgent {
            agents,
            modes,
            tools,
            mutation_travel,
            has_lifecycle,
        },
        abi_version,
        declared_imports,
        capabilities: reported_capabilities,
    })
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn validate_agents(agents: &[AgentInfo], has_lifecycle: bool) -> Result<(), Error> {
    if agents.is_empty() || agents.len() > 32 {
        return Err(Error::wasm("describe must contain 1..=32 agents"));
    }
    let mut names = HashSet::new();
    for agent in agents {
        if !valid_name(&agent.name) || !names.insert(&agent.name) {
            return Err(Error::wasm("invalid or duplicate agent name"));
        }
        if agent.tools.len() > 128 {
            return Err(Error::wasm("agent tool declaration count exceeds 128"));
        }
        let mut modes = HashSet::new();
        if agent.modes.is_empty()
            || agent.modes.len() > 32
            || agent
                .modes
                .iter()
                .any(|mode| !valid_name(&mode.name) || !modes.insert(&mode.name))
        {
            return Err(Error::wasm("invalid or duplicate agent mode"));
        }
        if let Some(overrides) = &agent.prompt_overrides {
            crate::context::system::validate_agent_prompt_overrides(overrides)?;
        }
        if !agent.lifecycle_events.is_empty() {
            if !has_lifecycle {
                return Err(Error::wasm(
                    "agent declares lifecycle_events but component does not export microcrab:agent/lifecycle@0.11.2",
                ));
            }
            let mut seen_events = HashSet::new();
            for kind in &agent.lifecycle_events {
                if !seen_events.insert(*kind) {
                    return Err(Error::wasm("duplicate entry in agent lifecycle_events"));
                }
            }
        }
    }
    Ok(())
}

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

struct RuntimeState {
    limits: StoreLimits,
    host: Option<Arc<dyn Host>>,
    // Binding exists only during an authorized call and is cleared before idle.
    binding: Option<SessionBinding>,
    tool_context: Option<ToolContext>,
    operation_scope: Option<(String, Value)>,
    references: Option<references::Ingress>,
    framed_content: Option<framed::Content>,
    mutation_scope: Option<MutationScope>,
    script_profile: script::ScriptProfile,
    init_owned_tools: std::collections::BTreeSet<String>,
    init_excluded_tools: Vec<String>,
    // Handles minted by the current authorized process execution only.
    borrowed_processes: HashSet<u64>,
    // Normalized creation metadata follows handles for cleanup/output transfer.
    // It grants no authority; every import validates the invocation proof.
    admitted_process_scope: Option<(Vec<String>, Value)>,
    process_launch_uncertain: bool,
    process_grants: HashMap<u64, (Vec<String>, Value)>,
    private_process_grants: HashMap<u64, String>,
    // Root confinement is authoritative even when guest code catches its ABI error.
    confinement_diagnostic: Option<crate::observation::diagnostics::ToolDiagnostic>,
    operation_cancelled: bool,
    operation_diagnostic_authoritative: bool,
    operation_diagnostic: Option<(crate::observation::diagnostics::ToolDiagnostic, String)>,
    known_write_committed: bool,
    host_info_json: Result<String, String>,
    runtime: Option<tokio::runtime::Handle>,
    runtime_persistent: Option<tokio::runtime::Handle>,
    idle_background: bool,
    cancellation: CancellationToken,
    epoch_cancellation: CancellationToken,
    deadline: Instant,
    max_input_bytes: usize,
    max_output_bytes: usize,
    // Shared invocation bounds permit pagination and file handle ops.
    // Discovery and instantiation have no operation context or allowance.
    fs_handles: host_fs::FsHandles,
    net_sockets: HashMap<u64, Arc<host_net::NetSocketScope>>,
    invocation_net_sockets: Vec<u64>,
    net_listeners: HashMap<u64, Arc<host_net::NetSocketScope>>,
    invocation_net_listeners: Vec<u64>,
    net_udp_sockets: HashMap<u64, Arc<host_net::NetSocketScope>>,
    invocation_net_udp_sockets: Vec<u64>,
    active_stream_cancels: Vec<CancellationToken>,
    operation_calls_remaining: u8,
    input_bytes_remaining: usize,
    output_bytes_remaining: usize,
}

impl Drop for RuntimeState {
    fn drop(&mut self) {
        for cancel in self.active_stream_cancels.drain(..) {
            cancel.cancel();
        }
        let remaining_sockets: Vec<(u64, Arc<host_net::NetSocketScope>)> =
            self.net_sockets.drain().collect();
        let remaining_listeners: Vec<(u64, Arc<host_net::NetSocketScope>)> =
            self.net_listeners.drain().collect();
        let remaining_udp: Vec<(u64, Arc<host_net::NetSocketScope>)> =
            self.net_udp_sockets.drain().collect();
        for (_, scope) in remaining_sockets
            .iter()
            .chain(remaining_listeners.iter())
            .chain(remaining_udp.iter())
        {
            scope.cancel.cancel();
        }
        let runtime = self
            .runtime_persistent
            .clone()
            .or_else(|| self.runtime.clone());
        if let Some(runtime) = runtime
            && (!remaining_sockets.is_empty()
                || !remaining_listeners.is_empty()
                || !remaining_udp.is_empty())
        {
            runtime.spawn(async move {
                for (id, scope) in remaining_sockets {
                    let handle =
                        microcrab_host_api::net::SocketHandle(microcrab_host_api::HandleId(id));
                    let ctx = microcrab_host_api::OpContext {
                        deadline: None,
                        cancel: CancellationToken::new(),
                        trace_id: scope.trace_id.clone(),
                        principal: scope.principal.clone(),
                    };
                    let _ = scope.backend.close_socket(&ctx, handle).await;
                }
                for (id, scope) in remaining_listeners {
                    let handle =
                        microcrab_host_api::net::ListenerHandle(microcrab_host_api::HandleId(id));
                    let ctx = microcrab_host_api::OpContext {
                        deadline: None,
                        cancel: CancellationToken::new(),
                        trace_id: scope.trace_id.clone(),
                        principal: scope.principal.clone(),
                    };
                    let _ = scope.backend.close_listener(&ctx, handle).await;
                }
                for (id, scope) in remaining_udp {
                    let handle =
                        microcrab_host_api::net::UdpSocketHandle(microcrab_host_api::HandleId(id));
                    let ctx = microcrab_host_api::OpContext {
                        deadline: None,
                        cancel: CancellationToken::new(),
                        trace_id: scope.trace_id.clone(),
                        principal: scope.principal.clone(),
                    };
                    let _ = scope.backend.close_udp(&ctx, handle).await;
                }
            });
        }
    }
}

impl RuntimeState {
    fn has_mutation_outcome(&self) -> bool {
        self.known_write_committed
    }
    fn confinement_failure(&self) -> Option<Error> {
        let mut diagnostic = self.confinement_diagnostic.clone()?;
        if self.known_write_committed {
            diagnostic.effects = crate::observation::diagnostics::EffectKnowledge::Committed;
        }
        Some(Error::diagnostic(diagnostic))
    }
}

struct Instance {
    store: Store<RuntimeState>,
    component_instance: wasmtime::component::Instance,
    bindings: GuestBindings,
    poisoned: bool,
    failure_evidence: Option<FailureEvidence>,
    recovery_cleanup: Option<RecoveryCleanup>,
}

/// Exact scope abandoned by an established trap. The Execution Registry and
/// Process Registry retain cleanup authority if this bounded join fails.
struct ExecutionCleanup {
    registry: std::sync::Weak<crate::runtime::execution::ExecutionRegistry>,
    id: crate::runtime::execution::ExecutionId,
}

impl ExecutionCleanup {
    fn capture(context: &ToolContext) -> Option<Self> {
        Some(Self {
            registry: std::sync::Weak::clone(&Arc::downgrade(&context.state.executions())),
            id: context.execution_id?,
        })
    }

    async fn acknowledge(&self) -> Result<(), Error> {
        let registry = self.registry.upgrade().ok_or(Error::Closed)?;
        registry.cleanup_controller(self.id).await
    }
}

struct RecoveryCleanup {
    execution: ExecutionCleanup,
    processes: Arc<dyn super::execution::process::ProcessControl>,
    handles: Vec<u64>,
    process_launch_uncertain: bool,
    redaction: super::execution::InvocationRedaction,
    timeout: Duration,
}

impl RecoveryCleanup {
    fn capture(state: &RuntimeState) -> Option<Self> {
        let context = state.tool_context.as_ref()?;
        Some(Self {
            execution: ExecutionCleanup::capture(context)?,
            processes: context.processes.clone(),
            handles: state
                .process_grants
                .keys()
                .filter(|id| !state.borrowed_processes.contains(id))
                .chain(state.private_process_grants.keys())
                .copied()
                .collect(),
            process_launch_uncertain: state.process_launch_uncertain,
            redaction: context.redaction_handle(),
            timeout: Duration::from_millis(context.state.snapshot().limits.lifecycle_timeout_ms),
        })
    }

    async fn acknowledge(&self, epoch_ended: &CancellationToken) -> bool {
        tokio::select! {
            biased;
            _ = epoch_ended.cancelled() => false,
            result = tokio::time::timeout(self.timeout, async {
                let processes = async {
                    let mut acknowledged = true;
                    for &id in &self.handles {
                        let handle = microcrab_host_api::process::ProcessHandle(microcrab_host_api::HandleId(id));
                        if (self.processes.owns_process(handle)
                            || self.processes.owns_private_process(handle))
                            && let Err(error) = self.processes.release_process(handle, CancellationToken::new()).await
                            && (self.processes.owns_process(handle)
                                || self.processes.owns_private_process(handle))
                        {
                            report_untransferred_process_cleanup_failure(&error, &self.redaction);
                            acknowledged = false;
                        }
                    }
                    acknowledged
                };
                let (processes, execution) = tokio::join!(processes, self.execution.acknowledge());
                processes && execution.is_ok() && !self.process_launch_uncertain
            }) => result.unwrap_or(false),
        }
    }
}

fn report_untransferred_process_cleanup_failure(
    error: &Error,
    redaction: &super::execution::InvocationRedaction,
) {
    let reason = redaction.redact_text(&error.diagnostic_reason());
    tracing::warn!(reason = %reason, "Untransferred WASM process cleanup failed");
}

fn clear_foreground_state(state: &mut RuntimeState) {
    state.framed_content = None;
    state.fs_handles.detach();
    let orphaned_sockets: Vec<(u64, Arc<host_net::NetSocketScope>)> = state
        .invocation_net_sockets
        .drain(..)
        .filter_map(|id| state.net_sockets.remove(&id).map(|scope| (id, scope)))
        .collect();
    let orphaned_listeners: Vec<(u64, Arc<host_net::NetSocketScope>)> = state
        .invocation_net_listeners
        .drain(..)
        .filter_map(|id| state.net_listeners.remove(&id).map(|scope| (id, scope)))
        .collect();
    let orphaned_udp: Vec<(u64, Arc<host_net::NetSocketScope>)> = state
        .invocation_net_udp_sockets
        .drain(..)
        .filter_map(|id| state.net_udp_sockets.remove(&id).map(|scope| (id, scope)))
        .collect();
    for (_, scope) in orphaned_sockets
        .iter()
        .chain(orphaned_listeners.iter())
        .chain(orphaned_udp.iter())
    {
        scope.cancel.cancel();
    }
    if let Some(runtime) = state
        .runtime_persistent
        .clone()
        .or_else(|| state.runtime.clone())
        && (!orphaned_sockets.is_empty()
            || !orphaned_listeners.is_empty()
            || !orphaned_udp.is_empty())
    {
        runtime.spawn(async move {
            for (id, scope) in orphaned_sockets {
                let handle =
                    microcrab_host_api::net::SocketHandle(microcrab_host_api::HandleId(id));
                let ctx = microcrab_host_api::OpContext {
                    deadline: None,
                    cancel: CancellationToken::new(),
                    trace_id: scope.trace_id.clone(),
                    principal: scope.principal.clone(),
                };
                let _ = scope.backend.close_socket(&ctx, handle).await;
            }
            for (id, scope) in orphaned_listeners {
                let handle =
                    microcrab_host_api::net::ListenerHandle(microcrab_host_api::HandleId(id));
                let ctx = microcrab_host_api::OpContext {
                    deadline: None,
                    cancel: CancellationToken::new(),
                    trace_id: scope.trace_id.clone(),
                    principal: scope.principal.clone(),
                };
                let _ = scope.backend.close_listener(&ctx, handle).await;
            }
            for (id, scope) in orphaned_udp {
                let handle =
                    microcrab_host_api::net::UdpSocketHandle(microcrab_host_api::HandleId(id));
                let ctx = microcrab_host_api::OpContext {
                    deadline: None,
                    cancel: CancellationToken::new(),
                    trace_id: scope.trace_id.clone(),
                    principal: scope.principal.clone(),
                };
                let _ = scope.backend.close_udp(&ctx, handle).await;
            }
        });
    }
    state.binding = None;
    state.tool_context = None;
    state.operation_scope = None;
    state.references = None;
    state.mutation_scope = None;
    state.init_owned_tools.clear();
    state.init_excluded_tools.clear();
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
    state.runtime = None;
    state.operation_calls_remaining = 0;
    state.input_bytes_remaining = 0;
    state.output_bytes_remaining = 0;
    state.cancellation = CancellationToken::new();
}

#[expect(
    clippy::too_many_arguments,
    reason = "Foreground guest calls carry distinct execution and epoch cancellation plus independently optional Session capabilities"
)]
fn prepare_foreground_store(
    compiled: &Compiled,
    mut store: wasmtime::StoreContextMut<'_, RuntimeState>,
    cancellation: CancellationToken,
    epoch_cancellation: CancellationToken,
    deadline: Instant,
    runtime: Option<tokio::runtime::Handle>,
    binding: Option<SessionBinding>,
    tool_context: Option<ToolContext>,
    operation_scope: Option<(String, Value)>,
) -> Result<(), Error> {
    {
        let state = store.data_mut();
        {
            let runtime = state.runtime.clone();
            let mut deadline = state.deadline;
            let res = state.fs_handles.cleanup(runtime.as_ref(), &mut deadline);
            state.deadline = deadline;
            res?;
        }
        state.idle_background = false;
        state.cancellation = cancellation;
        state.epoch_cancellation = epoch_cancellation;
        state.deadline = deadline;
    }
    store.set_epoch_deadline(1);
    {
        let state = store.data_mut();
        if runtime.is_some() && state.runtime_persistent.is_none() {
            state.runtime_persistent = runtime.clone();
        }
        state.runtime = runtime;
        state.binding = binding;
        state.tool_context = tool_context;
        state.operation_scope = operation_scope;
        state.references = None;
        state.mutation_scope = None;
        state.script_profile = compiled.script_profile;
        state.init_owned_tools = compiled
            .owned_tool_names
            .get()
            .cloned()
            .unwrap_or_default();
        state.init_excluded_tools.clear();
        state.process_grants.clear();
        state.private_process_grants.clear();
        state.admitted_process_scope = None;
        state.process_launch_uncertain = false;
        state.borrowed_processes.clear();
        state.invocation_net_sockets.clear();
        state.confinement_diagnostic = None;
        state.operation_cancelled = false;
        state.operation_diagnostic = None;
        state.operation_diagnostic_authoritative = false;
        state.known_write_committed = false;
        state.operation_calls_remaining = if state.tool_context.is_some() { 240 } else { 0 };
        state.input_bytes_remaining = compiled.limits.max_input_bytes;
        state.output_bytes_remaining = compiled.limits.max_output_bytes;
    }
    store.set_hostcall_fuel(compiled.limits.max_output_bytes);
    Ok(())
}

fn settle_foreground_store<T>(
    compiled: &Compiled,
    mut store: wasmtime::StoreContextMut<'_, RuntimeState>,
    _boundary: &EvidenceBoundary,
    cancellation: &CancellationToken,
    epoch_cancellation: &CancellationToken,
    result: Result<T, Error>,
    guest_failed: bool,
) -> (Result<T, Error>, actor::ActorOutcomeMeta) {
    let mut failure_evidence = result.as_ref().err().and_then(FailureEvidence::from_error);
    let mut poisoned = failure_evidence.is_some();
    if failure_evidence.is_some()
        && store
            .data()
            .tool_context
            .as_ref()
            .is_some_and(|context| context.subject.is_tool())
        && let Some(recovery_cleanup) = RecoveryCleanup::capture(store.data())
    {
        let settled = if epoch_cancellation.is_cancelled()
            || (cancellation.is_cancelled() && !store.data().has_mutation_outcome())
        {
            Err(Error::Cancelled)
        } else {
            result
        };
        return (
            settled,
            actor::ActorOutcomeMeta {
                init_ready: false,
                poisoned: true,
                failure_evidence,
                recovery_cleanup: Some(recovery_cleanup),
            },
        );
    }

    let fs_cleanup = {
        let state = store.data_mut();
        let runtime = state.runtime.clone();
        let mut deadline = state.deadline;
        let res = state.fs_handles.cleanup(runtime.as_ref(), &mut deadline);
        state.deadline = deadline;
        res
    };
    let processes_cleanup = lifecycle::cleanup_init_processes(store.data_mut());
    let cleanup = fs_cleanup.and(processes_cleanup);
    let cleanup_succeeded = cleanup.is_ok();
    let result = match (result, cleanup) {
        (_, Err(error)) | (Err(error), Ok(())) => Err(error),
        (Ok(value), Ok(())) => Ok(value),
    };
    failure_evidence = result.as_ref().err().and_then(FailureEvidence::from_error);
    poisoned |= failure_evidence.is_some() || matches!(&result, Err(Error::Wasm(_)));
    let meta = actor::ActorOutcomeMeta {
        init_ready: false,
        poisoned,
        failure_evidence,
        recovery_cleanup: None,
    };

    if epoch_cancellation.is_cancelled()
        || (cancellation.is_cancelled() && !store.data().has_mutation_outcome())
    {
        return (Err(Error::Cancelled), meta);
    }
    let state = store.data();
    if state.operation_scope.is_some()
        && state.operation_cancelled
        && !state.has_mutation_outcome()
    {
        return (Err(Error::Cancelled), meta);
    }
    if Instant::now() >= state.deadline {
        use crate::observation::diagnostics::{
            DiagnosticCode, DiagnosticLayer, DiagnosticPhase, ToolDiagnostic, WasmFailure,
        };
        if poisoned && let Err(error) = result {
            return (Err(error), meta);
        }
        let mut diagnostic = ToolDiagnostic::new(
            DiagnosticCode::Timeout,
            DiagnosticLayer::Runtime,
            DiagnosticPhase::GuestExecution,
        );
        diagnostic.wasm_failure = Some(WasmFailure::WallDeadline {
            wall_timeout_ms: Some(compiled.limits.timeout_ms),
        });
        diagnostic.effective_timeout_ms = Some(compiled.limits.timeout_ms);
        return (Err(Error::diagnostic(diagnostic)), meta);
    }
    if cleanup_succeeded && let Some(error) = state.confinement_failure() {
        return (Err(error), meta);
    }
    let effective_failure = result.is_err() || guest_failed;
    if cleanup_succeeded
        && !(state.has_mutation_outcome() && !effective_failure)
        && !poisoned
        && let Some((diagnostic, _)) = &state.operation_diagnostic
        && (effective_failure
            || state.operation_diagnostic_authoritative
            || diagnostic.code == crate::observation::diagnostics::DiagnosticCode::PathOutsideRoot)
        && (diagnostic.reason.is_some()
            || diagnostic.code == crate::observation::diagnostics::DiagnosticCode::PathOutsideRoot)
    {
        let mut diagnostic = diagnostic.clone();
        if state.known_write_committed {
            diagnostic.effects = crate::observation::diagnostics::EffectKnowledge::Committed;
        }
        return (Err(Error::diagnostic(diagnostic)), meta);
    }
    (result, meta)
}

/// A cached store must never retain the Session (or its command endpoint) while
/// idle. This guard also runs if a Host implementation unwinds on the worker.
struct InvocationScope<'a>(&'a mut Instance);
impl Drop for InvocationScope<'_> {
    fn drop(&mut self) {
        let state = self.0.store.data_mut();
        state.fs_handles.detach();
            if self.0.recovery_cleanup.is_none()
            && let (Some(runtime), Some(context)) = (&state.runtime, &state.tool_context)
        {
            let processes = context.processes.clone();
            let handles: Vec<_> = state
                .process_grants
                .keys()
                .filter(|id| !state.borrowed_processes.contains(id))
                .chain(state.private_process_grants.keys())
                .copied()
                .collect();
            if !handles.is_empty() {
                let redaction = context.redaction_handle();
                runtime.spawn(async move {
                    for id in handles {
                        let handle = microcrab_host_api::process::ProcessHandle(
                            microcrab_host_api::HandleId(id),
                        );
                        if (processes.owns_process(handle)
                            || processes.owns_private_process(handle))
                            && let Err(error) = processes
                                .release_process(handle, CancellationToken::new())
                                .await
                        {
                            report_untransferred_process_cleanup_failure(&error, &redaction);
                        }
                    }
                });
            }
        }
        clear_foreground_state(state);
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

    fn discover(&self) -> Result<String, Error> {
        self.run(
            &mut None,
            CancellationToken::new(),
            CancellationToken::new(),
            None,
            None,
            None,
            None,
            |bindings, store, boundary| {
                let result = run_async(None, async {
                    store
                        .run_concurrent(async |accessor| bindings.call_describe(accessor).await)
                        .await
                })
                .and_then(|res| res)
                .map_err(|error| self.execution_failure(boundary, error, Phase::Describe))?;
                let bytes = match &result {
                    Ok(value) | Err(value) => value.len(),
                };
                crate::budget::check(
                    crate::LimitKind::ToolOutput,
                    bytes,
                    self.limits.max_output_bytes,
                )
                .map_err(|error| match error {
                    Error::Limit(limit) => Error::Limit(limit.with_label("WASM response bytes")),
                    error => error,
                })?;
                result.map_err(|error| Error::Wasm(error.into()))
            },
        )
    }

    fn instantiate(
        &self,
        cancellation: CancellationToken,
        epoch_cancellation: CancellationToken,
        deadline: Instant,
        runtime: Option<&tokio::runtime::Handle>,
        boundary: &crate::observation::wasm::EvidenceBoundary,
    ) -> Result<Instance, Error> {
        run_async(
            runtime,
            self.instantiate_async(cancellation, epoch_cancellation, deadline, runtime, boundary),
        )
    }

    async fn instantiate_async(
        &self,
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
                script_profile: self.script_profile,
                init_owned_tools: Default::default(),
                init_excluded_tools: Vec::new(),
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
                host_info_json: self.host_info_json.clone(),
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
        if self.framed_invoke {
            framed::link(&mut linker).map_err(|error| boundary.failure(error, Phase::Instantiate))?;
        }
        if self.session_script {
            script::link(&mut linker, self.abi.session()).map_err(|error| boundary.failure(error, Phase::Instantiate))?;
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
            self.abi,
            self.framed_invoke,
            self.has_lifecycle,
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
    fn run<T>(
        &self,
        cached: &mut Option<Instance>,
        cancellation: CancellationToken,
        epoch_cancellation: CancellationToken,
        runtime: Option<tokio::runtime::Handle>,
        binding: Option<SessionBinding>,
        tool_context: Option<ToolContext>,
        operation_scope: Option<(String, Value)>,
        call: impl FnOnce(
            &GuestBindings,
            &mut Store<RuntimeState>,
            &crate::observation::wasm::EvidenceBoundary,
        ) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.run_with_instance(
            cached,
            cancellation,
            epoch_cancellation,
            runtime,
            binding,
            tool_context,
            operation_scope,
            |instance, boundary| call(&instance.bindings, &mut instance.store, boundary),
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Guest calls carry distinct execution and epoch cancellation plus independently optional Session capabilities"
    )]
    fn run_with_instance<T>(
        &self,
        cached: &mut Option<Instance>,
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
            if scope.0.store.data().tool_context.as_ref().is_some_and(|context| context.subject.is_tool()) {
                scope.0.recovery_cleanup = RecoveryCleanup::capture(scope.0.store.data());
                if scope.0.recovery_cleanup.is_some() {
                    if epoch_cancellation.is_cancelled()
                        || (cancellation.is_cancelled() && !scope.0.store.data().has_mutation_outcome())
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
            if scope.0.poisoned && let Err(error) = result {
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

/// The ticker stops and joins on every return, including traps and unwinding.
struct EpochTicker {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl EpochTicker {
    fn start(engine: Engine) -> Result<Self, Error> {
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let thread = std::thread::Builder::new()
            .name("microcrab-wasm-epoch".into())
            .spawn(move || {
                while !stopped.load(Ordering::Acquire) {
                    std::thread::park_timeout(Duration::from_millis(5));
                    engine.increment_epoch();
                }
            })?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }
}
impl Drop for EpochTicker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            thread.thread().unpark();
            let _ = thread.join();
        }
    }
}

#[async_trait]
impl Tool for WasmTool {
    fn definition(&self) -> ToolDefinition {
        self.definition.clone()
    }
    fn component_identity(&self) -> Option<&str> {
        Some(&self.compiled.admission_identity)
    }
    fn uses_glob_path_default(&self) -> bool {
        self.compiled.glob_paths_linked
            && self
                .definition
                .parameters
                .pointer("/properties/ignored_list/default")
                .and_then(Value::as_str)
                == Some(super::tool::GLOB_PATH_DEFAULT)
    }
    fn wasm_lifecycle(&self) -> Option<AgentLifecycle> {
        Some(AgentLifecycle {
            compiled: self.compiled.clone(),
        })
    }
    async fn execute(
        &self,
        arguments: Value,
        invocation: ToolContext,
    ) -> Result<NativeToolOutput, Error> {
        if invocation.cancellation.is_cancelled() {
            return Err(Error::Cancelled);
        }
        if !invocation.subject.is_tool() || invocation.tool != self.definition.name {
            return Err(Error::denied(
                "WASM export differs from the admitted invocation",
            ));
        }
        invocation
            .ensure_admitted(Some(&self.compiled.admission_identity))
            .map_err(admission_error)?;
        invocation
            .ensure_admitted_arguments(&arguments)
            .map_err(admission_error)?;
        let state = invocation.state.clone();
        if !state.is_attached() {
            return self
                .execute_bound(arguments, invocation, None, state.wasm_instances())
                .await;
        }
        let instances = state.wasm_instances();
        self.execute_bound(
            arguments,
            invocation,
            Some(SessionBinding::from_state(state)),
            instances,
        )
        .await
    }
}

impl WasmTool {
    async fn execute_bound(
        &self,
        arguments: Value,
        invocation: ToolContext,
        binding: Option<SessionBinding>,
        instances: Arc<EpochInstances>,
    ) -> Result<NativeToolOutput, Error> {
        if invocation.cancellation.is_cancelled() {
            return Err(Error::Cancelled);
        }
        if !arguments.is_object() {
            return Err(Error::Tool("WASM arguments must be an object".into()));
        }
        let arguments = serde_json::to_string(&arguments)?;
        let argument_limit = if self.compiled.framed_invoke {
            self.compiled.limits.memory_bytes
        } else {
            self.compiled.limits.max_input_bytes
        };
        crate::budget::check(
            crate::LimitKind::ToolArguments,
            arguments.len(),
            argument_limit,
        )
        .map_err(|error| match error {
            Error::Limit(limit) => {
                Error::Limit(limit.with_label("WASM argument bytes").before_effects())
            }
            error => error,
        })?;
        let compiled = self.compiled.clone();
        let name = self.definition.name.clone();
        struct InvokeCancelGuard(Option<CancellationToken>);
        impl Drop for InvokeCancelGuard {
            fn drop(&mut self) {
                if let Some(token) = self.0.take() {
                    token.cancel();
                }
            }
        }
        let cancellation = invocation.cancellation.child_token();
        let mut guard = InvokeCancelGuard(Some(cancellation.clone()));
        let runtime = tokio::runtime::Handle::current();
        let slot = instances.slot(&compiled)?;
        // In-flight waiters on the old generation keep that identity. Only a
        // separately dispatched call that sees it already fenced may select a
        // successor, and then it cannot retry after another trap.
        let observed_failed = slot.already_failed();
        let mut lease = slot.tool_lease(&cancellation).await?;
        if !lease.ready() && lease.poisoned().is_ok() {
            return Err(Error::Lifecycle("Agent initialization has not settled for this retained instance; initialize it with an explicit AgentInit scope or use Session".into()));
        }
        invocation
            .begin_dispatch(Some(&self.compiled.admission_identity))
            .map_err(admission_error)?;
        let (slot, lease) = if let Err(error) = lease.poisoned() {
            if !observed_failed {
                return Err(error);
            }
            let acknowledged = tokio::select! {
                biased;
                _ = cancellation.cancelled() => return Err(Error::Cancelled),
                result = lease.acknowledge_retirement(&slot) => result,
            };
            if !acknowledged {
                return Err(error);
            }
            let successor = instances.replace(&compiled, &slot)?.ok_or(error)?;
            drop(lease);
            let successor_lease = successor.tool_lease(&cancellation).await?;
            successor_lease.poisoned()?;
            (successor, successor_lease)
        } else {
            (slot, lease)
        };
        if !lease.ready() {
            return Err(Error::Lifecycle("Agent initialization has not settled for this retained instance; initialize it with an explicit AgentInit scope or use Session".into()));
        }
        let ingress = if compiled.session_script {
            Some(references::Ingress::new(&invocation, &cancellation).await?)
        } else {
            None
        };
        let mutation_scope = if compiled.mutation_travel
            && let Some(owner) = invocation.state.mutation_owner()
            && owner.supports_mutations()
            && let Some(host) = compiled.host.clone()
            && let Some(host_authority) = host.file_version_authority()
        {
            let (base_ref, invocation_id) = {
                let ledger_guard = owner.lock_ledger().await?;
                let snapshot = invocation.state.snapshot();
                let inv = crate::runtime::journal::MutationInvocation {
                    epoch_id: snapshot.epoch_id,
                    turn_id: invocation.turn_id.unwrap_or(snapshot.turn_id.unwrap_or(0)),
                    round_id: invocation.round_id.unwrap_or(snapshot.round_id.unwrap_or(0)),
                    call_id: invocation.call_id.clone(),
                    tool_name: name.clone(),
                };
                (ledger_guard.ledger().controlled_state_ref.clone(), inv)
            };
            let base_state = owner.read_controlled_state(base_ref.as_ref()).await?;
            Some(MutationScope::for_invoke(
                owner,
                host,
                invocation_id,
                compiled.evidence_component.clone(),
                host_authority,
                base_state,
                base_ref,
                arguments.len(),
            ))
        } else {
            None
        };
        let mutation = mutation_scope.map(|scope| (scope, arguments.clone()));
        let invoke_scope = mutation.as_ref().map(|(scope, _)| scope.clone());
        let result = slot
            .run_actor(lease, &runtime, |actor, epoch_cancellation| {
                let cancellation = cancellation.clone();
                let invocation = invocation.clone();
                let runtime = runtime.clone();
                let ingress = ingress.clone();
                Box::pin(async move {
                    let reply = actor
                        .invoke(
                            name,
                            arguments,
                            cancellation.clone(),
                            binding,
                            invocation.clone(),
                            ingress.clone(),
                            invoke_scope,
                            runtime,
                        )
                        .await;
                    let reply = match reply {
                        Ok(reply) => reply,
                        Err(err) => {
                            let failure_evidence = FailureEvidence::from_error(&err);
                            return (
                                Err(err),
                                actor::ActorOutcomeMeta {
                                    init_ready: false,
                                    poisoned: true,
                                    failure_evidence,
                                    recovery_cleanup: None,
                                },
                            );
                        }
                    };
                    let actor::InvokeReply { result, meta } = reply;
                    let committed = match result {
                        Ok((outcome, Some(staged))) => {
                            let commit_cancel = cancellation.child_token();
                            let commit = staged.commit(&invocation, &commit_cancel);
                            tokio::pin!(commit);
                            let commit_res = tokio::select! {
                                biased;
                                _ = epoch_cancellation.cancelled() => {
                                    commit_cancel.cancel();
                                    commit.await
                                }
                                res = &mut commit => res,
                            };
                            commit_res.map(|_| outcome)
                        }
                        Ok((outcome, None)) => Ok(outcome),
                        Err(err) => Err(err),
                    };
                    (committed, meta)
                })
            })
            .await;
        if result.is_ok() {
            guard.0 = None;
        }
        drop(guard);
        if let Some((scope, invoke_arguments)) = mutation {
            let (guest_returned_cleanly, result_json) = match &result {
                Ok(NativeToolOutput::Final(final_out)) => (true, final_out.content.clone()),
                Ok(NativeToolOutput::Buffered(_)) => (true, String::new()),
                Err(_) => (false, String::new()),
            };
            scope
                .finish_invoke(guest_returned_cleanly, invoke_arguments, result_json)
                .await?;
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
            script_profile: crate::runtime::wasm::script::ScriptProfile::Standard,
            init_owned_tools: Default::default(),
            init_excluded_tools: Vec::new(),
            confinement_diagnostic: None,
            operation_cancelled: false,
            operation_diagnostic: None,
            operation_diagnostic_authoritative: false,
            known_write_committed: false,
            host_info_json: Err("unavailable".into()),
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
        let invalid = WasmAgent::probe(b"not-a-wasm-component", WasmLimits::default(), host.clone());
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
}
