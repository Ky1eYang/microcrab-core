//! Component inspection, capability probing, static catalog and selection validation.
use super::*;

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
    /// One read-only projection per (Agent, mode), in static declaration order.
    #[serde(default)]
    pub agents: Vec<AgentInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_phase: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

/// An owned, redacted view for a blocking Resolve worker. Do not pass the
/// Journal or an unrestricted State handle across the Guest boundary.
pub struct ResolveBootstrap {
    pub(super) component: String,
    pub(super) agent: String,
    pub(super) mode: String,
    pub(super) variables: String,
}

impl ResolveBootstrap {
    pub fn agent(&self) -> &str {
        &self.agent
    }

    pub fn mode(&self) -> &str {
        &self.mode
    }

    pub fn from_recover(recover: &crate::runtime::journal::Recover) -> Result<Self, Error> {
        recover.validate()?;
        let component = recover
            .state
            .agent_component()
            .ok_or_else(|| Error::config("Resolve requires a frozen Agent component"))?;
        let agent = recover
            .agent
            .as_ref()
            .ok_or_else(|| Error::config("Resolve requires a frozen Agent identity"))?
            .current()?;
        let mode = recover
            .state
            .selected_mode
            .as_ref()
            .ok_or_else(|| Error::config("Resolve requires a retained Agent mode"))?;
        if !agent.modes.iter().any(|entry| entry.name == *mode) {
            return Err(Error::config(
                "Retained mode is absent from the frozen Agent",
            ));
        }
        Ok(Self {
            component: component.to_owned(),
            agent: agent.name,
            mode: mode.clone(),
            variables: recover.state.variables.resolve_bootstrap()?,
        })
    }
}

pub struct PreparedSelection {
    compiled: Arc<Compiled>,
    agent_index: usize,
    variables: Option<String>,
    has_invoke: bool,
    abi_version: String,
    declared_imports: Vec<String>,
    reported_capabilities: Vec<String>,
}

impl PreparedSelection {
    pub fn resolution_subject(&self) -> crate::policy::InvocationSubject {
        crate::policy::InvocationSubject::AgentLifecycle {
            component: self.compiled.evidence_component.clone(),
            event: "resolve".into(),
        }
    }

    /// Discover without an admitted Session. Host effects remain unavailable.
    pub fn discover(self) -> Result<WasmAgent, Error> {
        inspect_selection(self, None)
            .map(|inspected| inspected.agent)
            .map_err(|failure| failure.error)
    }

    /// The embedder reserves a lifecycle execution and records intent before
    /// calling this method. It owns durable settlement, including on interruption.
    pub async fn resolve(
        self,
        runtime: &crate::runtime::Runtime,
        mut invocation: ToolContext,
    ) -> Result<WasmAgent, Error> {
        let compiled = &self.compiled;
        let selected = &compiled.identities.agents()[self.agent_index];
        if invocation.subject != self.resolution_subject() {
            return Err(Error::lifecycle(
                "Resolve requires its own lifecycle execution",
            ));
        }
        if invocation.agent != selected.name
            || invocation.mode.as_ref() != Some(&compiled.resolved_mode)
        {
            return Err(Error::lifecycle(
                "Resolve Agent or mode differs from the prepared selection",
            ));
        }
        if invocation.processes.session_id() != invocation.session_id {
            return Err(Error::lifecycle(
                "Resolve process owner differs from the execution Session",
            ));
        }
        let host = invocation.processes.registry().source_host()?;
        if !compiled
            .host
            .as_ref()
            .is_some_and(|bound| Arc::ptr_eq(bound, &host))
        {
            return Err(Error::lifecycle("Resolve requires the selected Host"));
        }
        runtime.resolve_agent_binding(None)?;
        if let Some(binding) = runtime.agent_binding()
            && (binding.component() != compiled.evidence_component
                || !binding
                    .agents()
                    .iter()
                    .any(|agent| agent.name == selected.name)
                || !binding
                    .compiled
                    .host
                    .as_ref()
                    .is_some_and(|bound| Arc::ptr_eq(bound, &host)))
        {
            return Err(Error::lifecycle(
                "Resolve differs from the registered Runtime binding",
            ));
        }
        runtime
            .admit_guest_execution(
                &compiled.evidence_component,
                &compiled.admission_identity,
                &mut invocation,
            )
            .map_err(admission_error)?;
        invocation
            .begin_dispatch(Some(&compiled.admission_identity))
            .map_err(admission_error)?;
        invocation.cancellation = invocation.cancellation.child_token();
        let _cancel = CancelOnDrop(invocation.cancellation.clone());
        let dispatch = tracing::dispatcher::get_default(Clone::clone);
        tokio::task::spawn_blocking(move || {
            tracing::dispatcher::with_default(&dispatch, || {
                inspect_selection(self, Some(invocation))
                    .map(|inspected| inspected.agent)
                    .map_err(|failure| failure.error)
            })
        })
        .await
        .map_err(|cause| Error::config_with_private("Resolve worker failed", cause.to_string()))?
    }
}

pub(super) struct InspectedComponent {
    pub(super) agent: WasmAgent,
    pub(super) preparation_bytes: usize,
    pub(super) abi_version: String,
    pub(super) declared_imports: Vec<String>,
    pub(super) capabilities: Vec<String>,
}

pub(super) struct ProbeFailure {
    pub(super) error: Error,
    pub(super) phase: &'static str,
    pub(super) code: &'static str,
    pub(super) abi_version: Option<String>,
    pub(super) declared_imports: Vec<String>,
    pub(super) capabilities: Vec<String>,
    pub(super) diagnostic: String,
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

pub(super) fn validate_component_size(bytes: &[u8], limits: &WasmLimits) -> Result<(), Error> {
    limits.validate()?;
    crate::budget::check(
        crate::LimitKind::WasmBytes,
        bytes.len(),
        limits.max_component_bytes,
    )
    .map_err(|error| match error {
        Error::Limit(limit) => Error::Limit(limit.with_label("WASM artifact bytes")),
        error => error,
    })
}

/// Read display metadata without compiling or instantiating a Guest.
pub fn static_catalog(
    bytes: &[u8],
    limits: WasmLimits,
) -> Result<microcrab_agent_types::catalog::StaticCatalog, Error> {
    validate_component_size(bytes, &limits)?;
    microcrab_agent_types::catalog::StaticCatalog::from_component(bytes)
        .map_err(|cause| Error::config_with_private("Cannot read static Agent catalog", cause))
}

/// Probe each identity in its own instance. Never turn the union of different
/// modes into a Session binding, or report a healthy prefix on failure.
pub(super) fn probe_selections(
    bytes: &[u8],
    limits: WasmLimits,
    host: Arc<dyn Host>,
) -> Result<(InspectedComponent, Vec<AgentInfo>), Box<ProbeFailure>> {
    let catalog = match static_catalog(bytes, limits.clone()) {
        Ok(catalog) => catalog,
        Err(error) => {
            // Preserve the loader's size, compilation and legacy ABI diagnostics.
            inspect_component(bytes, limits, host, None, None)?;
            return Err(ProbeFailure::simple("validate", "invalid_catalog", error));
        }
    };
    // As for a single execution load, compilation precedes the Guest deadline.
    let _cached = get_or_compile_component(bytes)
        .map_err(|err| ProbeFailure::simple("compile", "compile_failed", err))?;
    let deadline = Instant::now() + Duration::from_millis(limits.timeout_ms);
    let mut remaining = limits.max_output_bytes;
    let mut projections = Vec::new();
    let mut last: Option<InspectedComponent> = None;
    for agent in catalog.agents() {
        for mode in &agent.modes {
            let mut budget = limits.clone();
            let available = deadline.saturating_duration_since(Instant::now());
            if available.is_zero() || remaining == 0 {
                return Err(ProbeFailure::simple(
                    "resolve",
                    "probe_budget_exceeded",
                    Error::wasm("Component probe exhausted its shared time or response budget"),
                ));
            }
            budget.timeout_ms = available.as_nanos().div_ceil(1_000_000) as u64;
            budget.max_output_bytes = remaining;
            let inspected = inspect_component(
                bytes,
                budget,
                host.clone(),
                Some((&agent.name, &mode.name)),
                None,
            )
            .map_err(|mut failure| {
                failure.diagnostic =
                    format!("{}/{}: {}", agent.name, mode.name, failure.diagnostic);
                failure
            })?;
            if Instant::now() >= deadline {
                return Err(ProbeFailure::simple(
                    "resolve",
                    "probe_budget_exceeded",
                    Error::wasm("Component probe exhausted its shared time budget"),
                ));
            }
            remaining = remaining.saturating_sub(inspected.preparation_bytes);
            // Selections are contiguous by Agent. Compare the complete policy
            // table before reducing each report row to its selected mode.
            let current = &inspected.agent.agents()[0];
            if let Some(previous) = last.as_ref().map(|item| &item.agent.agents()[0])
                && previous.name == current.name
                && (previous.tools != current.tools || previous.modes != current.modes)
            {
                let changed = if previous.tools != current.tools {
                    "tool definitions"
                } else {
                    "mode permissions"
                };
                return Err(ProbeFailure::detailed(
                    Phase::ProjectTools.label(),
                    "inconsistent_mode_projection",
                    Error::Wasm(
                        format!(
                            "{}/{}: {changed} differ across initial modes",
                            agent.name, mode.name
                        )
                        .into(),
                    ),
                    &inspected.abi_version,
                    &inspected.declared_imports,
                    &inspected.capabilities,
                ));
            }
            let mut projection = current.clone();
            projection.modes.retain(|item| item.name == mode.name);
            projections.push(projection);
            last = Some(inspected);
        }
    }
    Ok((
        last.expect("validated catalogs contain at least one mode"),
        projections,
    ))
}

pub(super) fn inspect_component(
    bytes: &[u8],
    limits: WasmLimits,
    host: Arc<dyn Host>,
    selection: Option<(&str, &str)>,
    bootstrap: Option<&ResolveBootstrap>,
) -> Result<InspectedComponent, Box<ProbeFailure>> {
    let prepared = prepare_component(bytes, limits, host, selection, bootstrap)?;
    inspect_selection(prepared, None)
}

pub(super) fn prepare_component(
    bytes: &[u8],
    limits: WasmLimits,
    host: Arc<dyn Host>,
    selection: Option<(&str, &str)>,
    bootstrap: Option<&ResolveBootstrap>,
) -> Result<PreparedSelection, Box<ProbeFailure>> {
    validate_component_size(bytes, &limits)
        .map_err(|err| ProbeFailure::simple("size", "size_exceeded", err))?;
    let evidence_component = crate::observation::wasm::digest(bytes);
    if let Some(view) = bootstrap {
        if view.component != evidence_component
            || selection != Some((view.agent.as_str(), view.mode.as_str()))
        {
            return Err(ProbeFailure::simple(
                "validate",
                "bootstrap_identity_mismatch",
                Error::config(
                    "Resolve bootstrap requires the exact retained component, Agent and mode",
                ),
            ));
        }
        crate::budget::check(
            crate::LimitKind::WasmBytes,
            view.variables.len(),
            limits.max_input_bytes,
        )
        .map_err(|error| ProbeFailure::simple("resolve", "bootstrap_size_exceeded", error))?;
    }
    let (engine, component) = get_or_compile_component(bytes)
        .map_err(|err| ProbeFailure::simple("compile", "compile_failed", err))?;
    let source: Arc<[u8]> = Arc::from(bytes);
    let component_type = component.component_type();
    let abi_version = microcrab_agent_wit::ABI_VERSION.to_owned();
    if component_type.get_export(&engine, "describe").is_some() {
        return Err(ProbeFailure::simple("abi", "unsupported_abi", Error::Wasm(
            format!("unsupported Agent ABI: microcrab:agent@0.12.0 describe is not executable; expected {abi_version} Resolve").into(),
        )));
    }
    match component_type
        .get_export(&engine, "resolve")
        .map(|item| item.ty)
    {
        Some(ComponentItem::ComponentFunc(func))
            if func.async_() && func.params().len() == 3 && func.results().len() == 1 => {}
        _ => {
            return Err(ProbeFailure::simple(
                "abi",
                "unsupported_abi",
                Error::Wasm(
                    format!("unsupported Agent ABI: required async resolve export ({abi_version})")
                        .into(),
                ),
            ));
        }
    }
    let identity = Arc::new(
        static_catalog(bytes, limits.clone())
            .map_err(|err| ProbeFailure::simple("validate", "invalid_catalog", err))?,
    );
    let invalid =
        |reason| ProbeFailure::simple("validate", "invalid_selection", Error::wasm(reason));
    let (agent_index, mode) = match selection {
        Some((name, mode)) => {
            let index = identity
                .agents()
                .iter()
                .position(|agent| agent.name == name)
                .ok_or_else(|| invalid("Selected Agent is absent from the static catalog"))?;
            if !identity.agents()[index]
                .modes
                .iter()
                .any(|entry| entry.name == mode)
            {
                return Err(invalid("Selected mode is absent from the static catalog"));
            }
            (index, mode)
        }
        None => {
            let [agent] = identity.agents() else {
                return Err(invalid("Multiple Agents require an explicit selection"));
            };
            let [mode] = agent.modes.as_slice() else {
                return Err(invalid("Multiple modes require an explicit selection"));
            };
            (0, mode.name.as_str())
        }
    };
    if component_type.get_export(&engine, "init").is_some() {
        return Err(ProbeFailure::simple("abi", "unsupported_abi", Error::Wasm(
            format!("unsupported Agent ABI: retired init export; expected {abi_version} on-session-created").into(),
        )));
    }
    match component_type
        .get_export(&engine, "on-session-created")
        .map(|item| item.ty)
    {
        None => {}
        Some(ComponentItem::ComponentFunc(func))
            if func.async_() && func.params().len() == 1 && func.results().len() == 1 => {}
        _ => {
            return Err(ProbeFailure::simple(
                "abi",
                "unsupported_abi",
                Error::Wasm(
                    format!(
                        "unsupported Agent ABI: invalid async on-session-created export (expected {abi_version})"
                    )
                    .into(),
                ),
            ));
        }
    }
    let has_invoke = match component_type
        .get_export(&engine, "invoke")
        .map(|item| item.ty)
    {
        None => false,
        Some(ComponentItem::ComponentFunc(func))
            if func.async_() && func.params().len() == 2 && func.results().len() == 1 =>
        {
            true
        }
        _ => {
            return Err(ProbeFailure::simple(
                "abi",
                "unsupported_abi",
                Error::Wasm(
                    format!(
                        "unsupported Agent ABI: invalid async invoke export (expected {abi_version})"
                    )
                    .into(),
                ),
            ));
        }
    };
    let declared_imports: Vec<String> = component_type
        .imports(&engine)
        .map(|(name, _)| name.to_owned())
        .collect();
    let framed = framed::discover(&component_type, &engine).map_err(|err| {
        ProbeFailure::detailed(
            "abi",
            "unsupported_abi",
            err,
            &abi_version,
            &declared_imports,
            &[],
        )
    })?;
    let mutation_interface =
        mutation_travel::discover(&component_type, &engine).map_err(|err| {
            ProbeFailure::detailed(
                "abi",
                "unsupported_abi",
                err,
                &abi_version,
                &declared_imports,
                &[],
            )
        })?;
    let lifecycle_interface =
        lifecycle_hooks::discover(&component_type, &engine).map_err(|err| {
            ProbeFailure::detailed(
                "abi",
                "unsupported_abi",
                err,
                &abi_version,
                &declared_imports,
                &[],
            )
        })?;
    let round_interface = round_hooks::discover(&component_type, &engine).map_err(|err| {
        ProbeFailure::detailed(
            "abi",
            "unsupported_abi",
            err,
            &abi_version,
            &declared_imports,
            &[],
        )
    })?;
    let collaboration_interface =
        collaboration_hooks::discover(&component_type, &engine).map_err(|err| {
            ProbeFailure::detailed(
                "abi",
                "unsupported_abi",
                err,
                &abi_version,
                &declared_imports,
                &[],
            )
        })?;
    let slash_interface = slash_hooks::discover(&component_type, &engine).map_err(|err| {
        ProbeFailure::detailed(
            "abi",
            "unsupported_abi",
            err,
            &abi_version,
            &declared_imports,
            &[],
        )
    })?;
    let mut capabilities = Vec::new();
    let mut linked_operations = HashSet::new();
    let mut host_info_linked = false;
    let mut has_process02 = false;
    let mut glob_paths_linked = false;
    for (name, import) in component_type.imports(&engine) {
        if framed
            .as_ref()
            .is_some_and(|interfaces| interfaces.tool_content == name)
        {
            continue;
        }
        if name == HOST_INFO_INTERFACE {
            host_info_linked = true;
        } else if name.starts_with("microcrab:agent/") {
            let err = Error::Wasm(
                format!(
                    "unsupported Agent ABI: execution requires {} ({abi_version}); historical Component pins must be migrated explicitly",
                    microcrab_agent_wit::ESSENTIAL_WORLD,
                )
                .into(),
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
            SESSION_TYPES_INTERFACE => None,
            HOST_PROCESS_INTERFACE => {
                has_process02 = true;
                Some("process02")
            }
            HOST_FS_INTERFACE => Some("fs02"),
            HOST_FS_ASYNC_INTERFACE => Some("fs_async02"),
            HOST_NET_INTERFACE => Some("net02"),
            "tool-output" | "tool-failure" | "init-result" | "init-error" | "creation-origin"
                if matches!(&import.ty, ComponentItem::Type(_)) =>
            {
                None
            }
            name if name == microcrab_agent_wit::SESSION_INTERFACE
                && script::valid_import(name, &import.ty, &engine) =>
            {
                None
            }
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
                        let prefix = if owner == "fs_async02" {
                            "fs-async"
                        } else {
                            "fs"
                        };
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
                    if host.supports(backend_operation) && host_net::supported_operation(&operation)
                    {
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
        .any(|(name, _)| name == microcrab_agent_wit::SESSION_INTERFACE);
    let script_profile = script::ScriptProfile::Standard;
    let compiled = Arc::new(Compiled {
        source,
        identities: identity.clone(),
        engine,
        component,
        framed,
        limits,
        host: Some(host),
        host_info_json: Arc::new(host_info_json),
        session_script,
        script_profile,
        evidence_component,
        admission_identity: format!("wasm-instance:{admission_id}"),
        glob_paths_linked,
        mutation_interface,
        lifecycle_interface,
        round_interface,
        collaboration_interface,
        slash_interface,
        agents: std::sync::OnceLock::new(),
        resolved_mode: mode.to_owned(),
    });
    Ok(PreparedSelection {
        variables: bootstrap.map(|view| view.variables.clone()),
        compiled,
        agent_index,
        has_invoke,
        abi_version,
        declared_imports,
        reported_capabilities,
    })
}

pub(super) fn inspect_selection(
    prepared: PreparedSelection,
    invocation: Option<ToolContext>,
) -> Result<InspectedComponent, Box<ProbeFailure>> {
    let PreparedSelection {
        compiled,
        agent_index,
        variables,
        has_invoke,
        abi_version,
        declared_imports,
        reported_capabilities,
    } = prepared;
    let variables = variables.as_deref().unwrap_or("{}");
    let selected = &compiled.identities.agents()[agent_index];
    let mode = &compiled.resolved_mode;
    let mutation_travel = compiled.mutation_interface.is_some();
    let has_lifecycle = compiled.lifecycle_interface.is_some();
    let has_round_hooks = compiled.round_interface.is_some();
    let has_collaboration_hooks = compiled.collaboration_interface.is_some();
    let has_slash_commands = compiled.slash_interface.is_some();
    let (resolved, preparation_bytes) = compiled
        .discover(selected, mode, variables, invocation)
        .map_err(|(phase, err)| {
            let code = match (phase, &err) {
                (Phase::Instantiate, Error::Diagnostic(diag))
                    if diag.layer == crate::observation::diagnostics::DiagnosticLayer::Runtime
                        && diag.phase
                            == crate::observation::diagnostics::DiagnosticPhase::Unknown
                        && diag.wasm_failure.is_none() =>
                {
                    "incompatible_wit"
                }
                (Phase::Instantiate, _) => "instantiate_failed",
                (Phase::ProjectTools, _) => "project_tools_failed",
                _ => "resolve_failed",
            };
            ProbeFailure::detailed(
                phase.label(),
                code,
                err,
                &abi_version,
                &declared_imports,
                &reported_capabilities,
            )
        })?;
    compiled.host_info_json.as_ref().as_ref().map_err(|error| {
        ProbeFailure::detailed(
            "instantiate",
            "instantiate_failed",
            Error::Wasm(error.clone().into()),
            &abi_version,
            &declared_imports,
            &reported_capabilities,
        )
    })?;
    let agents = vec![resolved];
    validate_agents(
        &agents,
        has_lifecycle,
        has_round_hooks,
        has_collaboration_hooks,
    )
    .map_err(|err| {
        ProbeFailure::detailed(
            "validate",
            "invalid_catalog",
            err,
            &abi_version,
            &declared_imports,
            &reported_capabilities,
        )
    })?;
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
    if !has_invoke && compiled.framed.is_none() && !definitions.is_empty() {
        return Err(ProbeFailure::detailed(
            "validate",
            "missing_tool_implementation",
            Error::wasm("Agent declares tools without invoke or invoke-framed"),
            &abi_version,
            &declared_imports,
            &reported_capabilities,
        ));
    }
    compiled.agents.get_or_init(|| agents);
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
        preparation_bytes,
        agent: WasmAgent {
            lifecycle: AgentLifecycle { compiled },
            modes,
            tools,
            mutation_travel,
            has_lifecycle,
            has_round_hooks,
            has_collaboration_hooks,
            has_slash_commands,
        },
        abi_version,
        declared_imports,
        capabilities: reported_capabilities,
    })
}

use microcrab_agent_types::catalog::{MAX_AGENTS, MAX_MODES, valid_name};

pub(super) fn validate_agents(
    agents: &[AgentInfo],
    has_lifecycle: bool,
    has_round_hooks: bool,
    has_collaboration_hooks: bool,
) -> Result<(), Error> {
    if agents.is_empty() || agents.len() > MAX_AGENTS {
        return Err(Error::wasm("resolution must contain 1..=32 agents"));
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
            || agent.modes.len() > MAX_MODES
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
                return Err(Error::Wasm(
                    format!(
                        "agent declares lifecycle_events but component does not export a compatible {}",
                        microcrab_agent_wit::LIFECYCLE_INTERFACE,
                    )
                    .into(),
                ));
            }
            let mut seen_events = HashSet::new();
            for kind in &agent.lifecycle_events {
                if !seen_events.insert(*kind) {
                    return Err(Error::wasm("duplicate entry in agent lifecycle_events"));
                }
            }
        }
        if !agent.round_hooks.is_empty() {
            if !has_round_hooks {
                return Err(Error::Wasm(
                    format!(
                        "agent declares round_hooks but component does not export a compatible {}",
                        microcrab_agent_wit::ROUND_INTERFACE,
                    )
                    .into(),
                ));
            }
            let mut seen_edges = HashSet::new();
            for edge in &agent.round_hooks {
                if !seen_edges.insert(*edge) {
                    return Err(Error::wasm("duplicate entry in agent round_hooks"));
                }
            }
        }
        if !agent.collaboration_events.is_empty() {
            if !has_collaboration_hooks {
                return Err(Error::Wasm(
                    format!(
                        "agent declares collaboration_events but component does not export a compatible {}",
                        microcrab_agent_wit::COLLABORATION_INTERFACE,
                    )
                    .into(),
                ));
            }
            let mut seen_collab = HashSet::new();
            for kind in &agent.collaboration_events {
                if !seen_collab.insert(*kind) {
                    return Err(Error::wasm("duplicate entry in agent collaboration_events"));
                }
            }
        }
    }
    Ok(())
}
