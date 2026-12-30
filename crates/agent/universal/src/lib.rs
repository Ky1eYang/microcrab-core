//! Host-aware universal execute agent. The guest has no direct OS access.
#![cfg_attr(not(target_arch = "wasm32"), forbid(unsafe_code))]
#![cfg_attr(not(any(test, feature = "std")), no_std)]

extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

#[cfg(all(target_arch = "wasm32", not(any(test, feature = "std"))))]
#[global_allocator]
static ALLOC: dlmalloc::GlobalDlmalloc = dlmalloc::GlobalDlmalloc;

#[cfg(all(target_arch = "wasm32", not(any(test, feature = "std"))))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

#[cfg(test)]
use microcrab_agent_types::AgentRole;
use microcrab_agent_types::{
    AgentInfo, Hint, HostInfo, OsFamily, Rule, Variable, catalog::StaticCatalog,
    resolution::Resolution,
};
use microcrab_protocol::ToolDefinition;
use serde_json::{Value, json};

fn shell_tool(host: &HostInfo) -> Result<Option<(&str, &'static str)>, String> {
    if !host.capabilities.iter().any(|linked| linked == "process") {
        return Ok(None);
    }
    let name = host
        .shell_tool_name()
        .filter(|name| {
            !matches!(
                *name,
                "job" | "delegate" | "sleep" | "reference" | "switch_mode"
            )
        })
        .ok_or("Host shell must provide a portable, nonreserved tool name")?;
    let description = match host.os_family {
        OsFamily::Windows => "Execute a PowerShell command using pwsh on the Windows Host.",
        OsFamily::Unix => "Execute a Bash command on the Unix Host.",
        OsFamily::Other => {
            "Execute a command using the configured Host shell. Consult Host environment information for its syntax and limitations."
        }
    };
    Ok(Some((name, description)))
}

const SHELL_UNAVAILABLE: &str =
    "Shell execution is unavailable on this Host; the linked process capability is required.";

fn private_shell(host: &HostInfo) -> bool {
    host.capabilities
        .iter()
        .any(|capability| capability == "process.private")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchSpec {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: Option<String>,
    pub private: bool,
}

pub fn build_process_spec(
    host: &HostInfo,
    command: &str,
    cwd: Option<String>,
    private: bool,
) -> LaunchSpec {
    let args = match host.os_family {
        OsFamily::Windows => vec![
            "-NoLogo".into(),
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-Command".into(),
            format!(
                "[Console]::InputEncoding = [System.Text.UTF8Encoding]::new($false); [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); $OutputEncoding = [Console]::OutputEncoding;\n{command}"
            ),
        ],
        OsFamily::Unix | OsFamily::Other => vec!["-c".into(), command.into()],
    };
    LaunchSpec {
        program: host.shell.clone(),
        args,
        cwd,
        private,
    }
}

const CATALOG: &[u8] = include_bytes!("../catalog.json");

use microcrab_agent_types::resolution::{ResolvedAgent, ToolProjection};

#[cfg(test)]
fn describe(host: &HostInfo) -> Result<Vec<AgentInfo>, String> {
    let catalog = StaticCatalog::from_json(CATALOG)?;
    let [identity] = catalog.agents() else {
        return Err("Universal requires one agent identity".into());
    };
    let [mode] = identity.modes.as_slice() else {
        return Err("Universal requires one mode".into());
    };
    let (resolved, tools) = prepare(&catalog, host, &identity.name, &mode.name)?;
    Ok(vec![resolved.bind(identity, &mode.name, Some(tools))?])
}

/// Resolve one explicit selection without probing the Host during tool projection.
pub fn resolve(
    host: &HostInfo,
    agent: &str,
    mode: &str,
) -> Result<(ResolvedAgent, ToolProjection), String> {
    prepare(&StaticCatalog::from_json(CATALOG)?, host, agent, mode)
}

fn prepare(
    catalog: &StaticCatalog,
    host: &HostInfo,
    name: &str,
    mode: &str,
) -> Result<(ResolvedAgent, ToolProjection), String> {
    catalog.resolve(name, mode, |agent| {
        project(host, agent).unwrap_or_else(Resolution::Incompatible)
    })
}

fn project(host: &HostInfo, mut agent: AgentInfo) -> Result<Resolution, String> {
    let shell = shell_tool(host)?;
    let private = private_shell(host);
    let execution = "Returns a complete result or a buffered receipt with id=session_id/execution_id and optional nonconsuming initial stdout/stderr.";
    let yield_description = "Initial wait, 0..=60000 ms; zero requests an immediate receipt. Omission defaults to 1000; null is invalid. Ending the wait does not terminate or restart the process.";
    let mut tools: Vec<_> = shell.into_iter().map(|(name, description)| ToolDefinition {
        attachment_types: Vec::new(),
        name: name.into(),
        description: format!("{description} {execution}"),
        parameters: json!({
            "type":"object",
            "properties":{
                "command":{"type":"string","minLength":1,"description":"Host shell command, nonempty and without NUL; null is invalid."},
                "cwd":{"type":"string","minLength":1,"description":"Host cwd, relative to its workspace root or absolute within it; nonempty, no NUL. Omission uses the workspace root; null is invalid."},
                "yield_ms":{"type":"integer","minimum":0,"maximum":60000,"default":1000,"description":yield_description}
            },
            "required":["command"],
            "additionalProperties":false
        }),
    }).collect();
    if private && let Some(tool) = tools.first_mut() {
        tool.parameters["properties"]["capture"] = json!({"type":"string","enum":["text","private"],"description":"Omit for ordinary text. Private capture retains raw stdout without an initial page, discards stderr and closes stdin; it always returns an execution handle."});
        tool.parameters["properties"]["media_type"] = json!({"type":"string","maxLength":127,"pattern":"^[a-z0-9][a-z0-9!#$&^_.+-]*/[a-z0-9][a-z0-9!#$&^_.+-]*$","description":"Required for private capture only. Declared MIME (use application/octet-stream if unknown); this does not verify the contents."});
        tool.parameters["allOf"] = json!([
            {"if":{"properties":{"capture":{"const":"private"}},"required":["capture"]},"then":{"required":["media_type"]},"else":{"not":{"required":["media_type"]}}}
        ]);
    }
    let (description, rules, mut hints, permissions) = match shell {
        Some((name, description)) => (
            "Universal agent for executing commands on the configured Host.",
            vec![Rule { name: "host_scope".into(), description: "Use the advertised Host shell, keep the working directory within the configured root, and inspect execution output before claiming completion.".into() }],
            vec![Hint { name: "shell_syntax".into(), description: description.into() }],
            {
                let mut rules = vec![json!({"tool":{"kind":"exact","value":name}, "args":[], "action":"allow"})];
                if private {
                    rules.push(json!({"tool":{"kind":"exact","value":name}, "args":[{"pointer":"/capture","matcher":{"kind":"exact","value":"private"}}], "action":"ask"}));
                }
                serde_json::from_value(Value::Array(rules)).map_err(|e| e.to_string())?
            },
        ),
        None => (
            "Universal conversational agent. Shell execution is unavailable on this Host.",
            vec![Rule { name: "host_scope".into(), description: "Shell execution is unavailable on this Host; do not claim to run commands or inspect command output.".into() }],
            vec![Hint { name: "shell_unavailable".into(), description: SHELL_UNAVAILABLE.into() }],
            vec![],
        ),
    };
    let mut variables = Variable::default();
    variables
        .inject("description", description)
        .map_err(|e| e.to_string())?;
    variables
        .inject("rules", rules)
        .map_err(|e| e.to_string())?;
    if let Some(description) = &host.description {
        hints.push(Hint {
            name: "host_environment".into(),
            description: description.clone(),
        });
    }
    variables
        .inject("hints", hints)
        .map_err(|e| e.to_string())?;
    agent.modes[0].permissions = permissions;
    agent.tools = tools;
    agent.variables = variables;
    agent.round_hooks = vec![microcrab_agent_types::RoundEdge::BeforeRound];
    Ok(if shell.is_some() {
        Resolution::Ready(agent)
    } else {
        Resolution::Degraded(agent)
    })
}

/// Independently validate every call; no discovery state survives a fresh store.
pub fn invoke_with_shell(
    host: &HostInfo,
    name: &str,
    arguments: &str,
    shell: impl FnOnce(&str) -> Result<String, String>,
) -> Result<String, String> {
    let (expected, _) = shell_tool(host)?.ok_or(SHELL_UNAVAILABLE)?;
    validate_shell_name(expected, name)?;
    let args: Value = serde_json::from_str(arguments).map_err(|e| e.to_string())?;
    validate_shell_arguments(host, &args)?;
    shell(arguments)
}

fn validate_shell_name(expected: &str, name: &str) -> Result<(), String> {
    if name != expected {
        return Err(format!("unknown tool for this Host: {name}"));
    }
    Ok(())
}

fn validate_shell_arguments(host: &HostInfo, args: &Value) -> Result<(), String> {
    let object = args.as_object().ok_or("arguments must be a JSON object")?;
    if object.keys().any(|key| {
        !matches!(
            key.as_str(),
            "command" | "cwd" | "yield_ms" | "capture" | "media_type"
        )
    }) {
        return Err("unknown shell argument".into());
    }
    let command = object
        .get("command")
        .and_then(Value::as_str)
        .ok_or("command must be a string")?;
    if command.is_empty() || command.contains('\0') {
        return Err("command must be nonempty and contain no NUL".into());
    }
    if let Some(cwd) = object.get("cwd")
        && !cwd
            .as_str()
            .is_some_and(|value| !value.is_empty() && !value.contains('\0'))
    {
        return Err("cwd must be a nonempty string without NUL".into());
    }
    if let Some(value) = object.get("yield_ms")
        && !value.as_u64().is_some_and(|value| value <= 60_000)
    {
        return Err("yield_ms must be 0..=60000 milliseconds".into());
    }
    match (object.get("capture"), object.get("media_type")) {
        (None, None) => {}
        (Some(mode), None) if mode.as_str() == Some("text") && private_shell(host) => {}
        (Some(mode), Some(mime))
            if mode.as_str() == Some("private")
                && private_shell(host)
                && mime
                    .as_str()
                    .is_some_and(microcrab_agent_types::is_capture_mime) => {}
        _ => return Err("private capture requires Host support and a canonical media_type".into()),
    }
    Ok(())
}

#[cfg(target_arch = "wasm32")]
mod component {
    use alloc::borrow::ToOwned;
    use alloc::format;
    use alloc::string::{String, ToString};
    use alloc::vec::Vec;
    include!(concat!(env!("OUT_DIR"), "/guest-bindings.rs"));
    struct Universal;
    // Single-threaded wasm32 invariant: never `.await` or re-enter `resolve` while locked.
    static PROJECTION: spin::Mutex<Option<microcrab_agent_types::resolution::PendingProjection>> =
        spin::Mutex::new(None);

    /// Preserve the typed Host category without interpreting implementation messages.
    /// Runtime supplies sanitized messages; this guest retains category and retryability.
    fn host_failure(
        error: microcrab::host::types::HostError,
    ) -> microcrab::session::types::ToolFailure {
        use microcrab::host::types::ErrorCategory;
        use microcrab::session::types::{FailureKind, ToolFailure};
        let (kind, code) = match error.category {
            ErrorCategory::NotFound => (FailureKind::Failed, "host_not_found"),
            ErrorCategory::Permission => (FailureKind::Failed, "host_permission"),
            ErrorCategory::Timeout => (FailureKind::Timeout, "host_timeout"),
            ErrorCategory::Cancelled => (FailureKind::Cancelled, "host_cancelled"),
            ErrorCategory::Conflict => (FailureKind::Failed, "host_conflict"),
            ErrorCategory::Unsupported => (FailureKind::Failed, "host_unsupported"),
            ErrorCategory::Io => (FailureKind::Failed, "host_io"),
        };
        ToolFailure {
            kind,
            code: code.into(),
            message: error.message,
            retryable: error.retryable,
        }
    }

    use exports::microcrab::agent::framed_invoke::{self, Completion};
    use exports::microcrab::agent::round;
    use microcrab::agent::tool_content::{self, Invocation, ResultPiece, TransferError};
    use microcrab::auxiliary0_12_1::vault;
    use microcrab::session::types::{FailureKind, FinalOutput, ProcessJob};

    const CONTENT_FRAME_BYTES: u32 = 64 * 1024;
    const MAX_ARGUMENT_BYTES: usize = 16 * 1024 * 1024;

    enum ShellOutput {
        Final {
            content: String,
            failure: Option<ToolFailure>,
        },
        ProcessJob(ProcessJob),
    }

    fn failure(code: &str, message: String) -> ToolFailure {
        ToolFailure {
            kind: FailureKind::Failed,
            code: code.into(),
            message,
            retryable: false,
        }
    }

    impl Universal {
        async fn run_shell(
            name: &str,
            read_arguments: impl FnOnce() -> Result<super::Value, ToolFailure>,
        ) -> Result<ShellOutput, ToolFailure> {
            use microcrab::auxiliary0_12_0::process::{
                self as runner, ObserveOptions, ProcessError, RunOutcome, Stage,
            };
            use microcrab::host::process;
            let imported = microcrab::host::host_info::host_info()
                .map_err(|error| failure("host_info", error.message))?;
            let host: super::HostInfo =
                serde_json::from_str(&imported).map_err(|e| failure("host_info", e.to_string()))?;
            let (expected, _) = super::shell_tool(&host)
                .map_err(|e| failure("invalid_argument", e))?
                .ok_or_else(|| failure("shell_unavailable", super::SHELL_UNAVAILABLE.into()))?;
            super::validate_shell_name(expected, name)
                .map_err(|e| failure("invalid_argument", e))?;
            let args = read_arguments()?;
            super::validate_shell_arguments(&host, &args)
                .map_err(|e| failure("invalid_argument", e))?;
            let command = args["command"].as_str().expect("validated command");
            let cwd = args
                .get("cwd")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            let private =
                args.get("capture").and_then(serde_json::Value::as_str) == Some("private");
            let private_media_type = if private {
                Some(
                    args["media_type"]
                        .as_str()
                        .expect("validated MIME")
                        .to_owned(),
                )
            } else {
                None
            };
            let yield_ms = args
                .get("yield_ms")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(1000);
            let launch = super::build_process_spec(&host, command, cwd, private);
            let spec = process::ProcessSpec {
                program: launch.program,
                args: launch.args,
                cwd: launch.cwd,
                env: Vec::new(),
                pty: None,
                capture: if launch.private {
                    process::CaptureMode::PrivateBytes
                } else {
                    process::CaptureMode::Pipes
                },
                detach_descendants: false,
            };
            let outcome = runner::run(
                spec,
                ObserveOptions {
                    yield_ms,
                    final_bytes: 64,
                    prefix_limit: 65,
                    allow_short_release: !launch.private,
                },
            )
            .await
            .map_err(|err: ProcessError| {
                let mut reported = host_failure(err.host);
                if matches!(err.stage, Stage::Spawn)
                    && matches!(reported.kind, FailureKind::Timeout)
                {
                    reported.code = "startup_timeout".into();
                }
                reported
            })?;
            match outcome {
                RunOutcome::Final(short) => {
                    let reported = if let Some(message) = short.failed_message {
                        Some(failure("process_failed", message))
                    } else if let Some(code) = short.exit_code.filter(|code| *code != 0) {
                        Some(failure(
                            "process_exit",
                            format!("Process exited with code {code}"),
                        ))
                    } else {
                        None
                    };
                    let content = serde_json::to_string(&serde_json::json!({
                        "stdout": String::from_utf8_lossy(&short.stdout),
                        "stderr": String::from_utf8_lossy(&short.stderr),
                        "exit_code": short.exit_code
                    }))
                    .map_err(|e| failure("serialization", e.to_string()))?;
                    Ok(ShellOutput::Final {
                        content,
                        failure: reported,
                    })
                }
                RunOutcome::Job(job) => Ok(ShellOutput::ProcessJob(ProcessJob {
                    process: job.process,
                    initial_stdout: job.initial_stdout,
                    initial_stderr: job.initial_stderr,
                    truncated: job.truncated,
                    include_initial: job.include_initial,
                    private_media_type,
                })),
            }
        }
    }
    impl Guest for Universal {
        async fn resolve(agent: String, mode: String, bootstrap: String) -> Result<String, String> {
            let mut slot = PROJECTION.lock();
            let pending = slot.get_or_insert_with(Default::default);
            pending.prepare(&bootstrap, true, |_| {
                let imported =
                    microcrab::host::host_info::host_info().map_err(|error| error.message)?;
                let host = serde_json::from_str(&imported).map_err(|e| e.to_string())?;
                super::resolve(&host, &agent, &mode)
            })
        }

        fn project_tools() -> Result<String, String> {
            PROJECTION
                .lock()
                .get_or_insert_with(Default::default)
                .take()
        }

        async fn invoke(name: String, arguments: String) -> Result<ToolOutput, ToolFailure> {
            let output = Self::run_shell(&name, || {
                serde_json::from_str(&arguments)
                    .map_err(|error| failure("invalid_argument", error.to_string()))
            })
            .await?;
            Ok(match output {
                ShellOutput::Final { content, failure } => ToolOutput::Final(FinalOutput {
                    content,
                    failure,
                    attachments: Vec::new(),
                }),
                ShellOutput::ProcessJob(job) => ToolOutput::ProcessJob(job),
            })
        }
    }

    fn read_framed_arguments(call: &Invocation) -> Result<super::Value, ToolFailure> {
        let mut buf = Vec::new();
        loop {
            let chunk = tool_content::read_arguments(call, CONTENT_FRAME_BYTES)
                .map_err(|error| transfer_failure("Reading tool arguments", error))?;
            if chunk.is_empty() {
                break;
            }
            if chunk.len() > MAX_ARGUMENT_BYTES.saturating_sub(buf.len()) {
                return Err(transfer_failure(
                    "Reading tool arguments",
                    TransferError::Limit,
                ));
            }
            buf.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&buf).map_err(|error| failure("invalid_argument", error.to_string()))
    }

    fn transfer_failure(operation: &str, error: TransferError) -> ToolFailure {
        let (kind, code) = match error {
            TransferError::Unavailable => (FailureKind::Failed, "content_unavailable"),
            TransferError::Invalid => (FailureKind::Failed, "content_invalid"),
            TransferError::Limit => (FailureKind::Failed, "content_limit"),
            TransferError::Cancelled => (FailureKind::Cancelled, "content_cancelled"),
        };
        ToolFailure {
            kind,
            code: code.into(),
            message: format!("{operation} failed: {}", error.name()),
            retryable: false,
        }
    }

    impl framed_invoke::Guest for Universal {
        async fn invoke_framed(name: String, call: &Invocation) -> Result<Completion, ToolFailure> {
            let output = Self::run_shell(&name, || read_framed_arguments(call)).await?;
            Ok(match output {
                ShellOutput::Final { content, failure } => {
                    for chunk in content.as_bytes().chunks(CONTENT_FRAME_BYTES as usize) {
                        tool_content::write_result(call, &ResultPiece::Text(chunk.to_vec()))
                            .map_err(|error| transfer_failure("Writing tool result", error))?;
                    }
                    Completion::Final(failure)
                }
                ShellOutput::ProcessJob(job) => Completion::ProcessJob(job),
            })
        }
    }

    impl round::Guest for Universal {
        async fn on_round(event: round::RoundEvent) -> Result<(), round::Failure> {
            if event.edge != round::RoundEdge::BeforeRound {
                return Ok(());
            }
            let scope = vault::RoundScopeRef {
                session_id: event.session_id,
                epoch_id: event.epoch_id,
                turn_id: event.turn_id,
                round_id: event.round_id,
                edge: "before-round".into(),
                revision: event.revision,
            };
            let selection = vault::RuleSelection {
                presets: alloc::vec!["default".into()],
                exclude_presets: Vec::new(),
                custom_rules: Vec::new(),
            };
            vault::mask_snapshot(&scope, &selection)
                .map(|_| ())
                .map_err(|err| round::Failure {
                    code: err.code,
                    message: err.message,
                })
        }
    }

    export!(Universal);
}

#[cfg(test)]
mod tests {
    use super::*;
    fn host(os_family: OsFamily) -> HostInfo {
        let (path_separator, newline) = match os_family {
            OsFamily::Windows => ("\\", "\r\n"),
            OsFamily::Unix => ("/", "\n"),
            OsFamily::Other => ("", ""),
        };
        HostInfo {
            os_family,
            os: "fixture".into(),
            arch: "fixture".into(),
            shell: "fixture".into(),
            path_separator: path_separator.into(),
            newline: newline.into(),
            capabilities: vec!["process".into()],
            resources: None,
            virtual_shell: None,
            description: None,
        }
    }
    #[test]
    fn host_shell_and_environment_are_generic_and_do_not_grant_linkage() {
        let mut host = host(OsFamily::Other);
        host.shell = "custom-shell".into();
        host.description = Some("Host supplied grammar and interpreter limitations: λ.".into());
        let agent = describe(&host).unwrap().remove(0);
        assert_eq!(agent.tools[0].name, "custom-shell");
        let hints = agent
            .variables
            .extract::<Vec<Hint>>("hints")
            .unwrap()
            .unwrap();
        assert!(hints.iter().any(|hint| hint.name == "host_environment"
            && Some(&hint.description) == host.description.as_ref()));
        let arguments = r#"{"command":"custom-command 'λ'"}"#;
        assert_eq!(
            invoke_with_shell(&host, "custom-shell", arguments, |args| Ok(args.into())).unwrap(),
            arguments
        );
        assert!(
            invoke_with_shell(&host, "bash", arguments, |_| panic!(
                "wrong tool reached Host"
            ))
            .is_err()
        );
        host.description = None;
        let hints = describe(&host)
            .unwrap()
            .remove(0)
            .variables
            .extract::<Vec<Hint>>("hints")
            .unwrap()
            .unwrap();
        assert!(!hints.iter().any(|hint| hint.name == "host_environment"));
        for capabilities in [vec!["shell".into()], vec![]] {
            host.capabilities = capabilities;
            host.description = Some("Descriptive text claims all operations are available.".into());
            assert!(describe(&host).unwrap()[0].tools.is_empty());
            assert!(
                invoke_with_shell(&host, "custom-shell", arguments, |_| panic!(
                    "unlinked Host reached"
                ))
                .is_err()
            );
        }
    }

    #[test]
    fn invalid_or_reserved_host_shell_identity_is_rejected() {
        for shell in [
            "",
            "/bin/custom",
            "two words",
            "job",
            "delegate",
            "sleep",
            "reference",
        ] {
            let mut host = host(OsFamily::Other);
            host.shell = shell.into();
            assert!(describe(&host).is_err());
        }
    }

    #[test]
    fn resolve_checks_selection_and_keeps_host_projection_out_of_identity() {
        let mut environment = host(OsFamily::Unix);
        use microcrab_agent_types::resolution::Availability;
        let catalog = StaticCatalog::from_json(CATALOG).unwrap();
        let identity = &catalog.agents()[0];
        let (full, tools) = resolve(&environment, "universal", "execute").unwrap();
        assert_eq!(full.availability, Availability::Ready);
        let full = full.bind(identity, "execute", Some(tools)).unwrap();
        assert_eq!(full.tools.len(), 1);
        assert!(!full.modes[0].permissions.is_empty());
        assert_eq!(describe(&environment).unwrap(), core::slice::from_ref(&full));
        environment.capabilities.clear();
        let (chat, tools) = resolve(&environment, "universal", "execute").unwrap();
        assert_eq!(chat.availability, Availability::Degraded);
        let chat = chat.bind(identity, "execute", Some(tools)).unwrap();
        assert!(chat.tools.is_empty());
        assert!(chat.modes[0].permissions.is_empty());
        catalog.verify_loaded(core::slice::from_ref(&full)).unwrap();
        catalog.verify_loaded(core::slice::from_ref(&chat)).unwrap();
        for field in ["rules", "hints"] {
            assert_ne!(full.variables.get(field), chat.variables.get(field));
        }
        for (agent, mode) in [("unknown", "execute"), ("universal", "unknown")] {
            let result = resolve(&environment, agent, mode);
            assert!(result.is_err());
        }
    }

    #[test]
    fn host_catalog_and_values_are_accurate() {
        for (family, name, syntax) in [
            (OsFamily::Windows, "pwsh", "PowerShell"),
            (OsFamily::Unix, "bash", "Bash"),
        ] {
            let agents = describe(&host(family)).unwrap();
            let agent = &agents[0];
            assert_eq!(agent.name, "universal");
            StaticCatalog::from_json(CATALOG)
                .unwrap()
                .verify_loaded(&agents)
                .unwrap();
            assert_eq!(agent.modes[0].name, "execute");
            assert_eq!(agent.modes[0].role, AgentRole::Both);
            let expected: Vec<_> = serde_json::from_value(json!([
                {"tool":{"kind":"exact","value":name},"args":[],"action":"allow"}
            ]))
            .unwrap();
            assert_eq!(agent.modes[0].permissions, expected);
            let rules: Vec<Rule> = agent.variables.extract("rules").unwrap().unwrap();
            assert!(
                rules
                    .iter()
                    .any(|r| r.description.contains("Use the advertised Host shell"))
            );
            assert_eq!(agent.tools.len(), 1);
            assert_eq!(agent.tools[0].name, name);
            assert!(agent.tools[0].description.contains(syntax));
            assert!(agent.variables.get("description").unwrap().is_string());
            assert!(agent.variables.get("rules").unwrap().is_array());
            assert!(agent.variables.get("hints").unwrap().is_array());
            assert_eq!(
                invoke_with_shell(&host(family), name, r#"{"command":"echo ok"}"#, |request| {
                    Ok(request.into())
                })
                .unwrap(),
                r#"{"command":"echo ok"}"#
            );
        }
        assert_eq!(
            describe(&host(OsFamily::Other)).unwrap()[0].tools[0].name,
            "fixture"
        );
    }
    #[test]
    fn shell_schema_describes_yield_defaults_and_process_lifecycle() {
        for family in [OsFamily::Windows, OsFamily::Unix] {
            let agents = describe(&host(family)).unwrap();
            let tool = &agents[0].tools[0];
            assert!(tool.description.contains("id=session_id/execution_id"));
            assert!(!tool.description.contains("job"));
            assert!(!tool.description.contains("drain"));
            assert!(!tool.description.contains("job_id"));
            assert!(!tool.description.contains("actual PID"));
            let properties = tool.parameters["properties"].as_object().unwrap();
            assert!(!properties.contains_key("timeout_ms"));
            for (name, property) in properties {
                let description = property["description"].as_str().unwrap();
                assert!(
                    description.len() >= 20,
                    "missing useful description: {name}"
                );
                if name != "command" {
                    assert!(description.contains("Omission"), "missing default: {name}");
                    assert!(
                        description.contains("null"),
                        "missing null semantics: {name}"
                    );
                }
            }
            let yield_ms = &properties["yield_ms"];
            assert_eq!(yield_ms["default"], json!(1000));
            assert_eq!(yield_ms["minimum"], json!(0));
            assert_eq!(yield_ms["maximum"], json!(60000));
            assert!(
                yield_ms["description"]
                    .as_str()
                    .unwrap()
                    .contains("does not terminate or restart")
            );
        }
    }
    #[test]
    fn private_capture_is_host_gated_and_asks_without_changing_text_default() {
        let mut host = host(OsFamily::Unix);
        let private =
            r#"{"command":"produce","capture":"private","media_type":"application/octet-stream"}"#;
        assert!(invoke_with_shell(&host, "bash", private, |_| panic!("must not launch")).is_err());
        host.capabilities.push("process.private".into());
        let agents = describe(&host).unwrap();
        let tool = &agents[0].tools[0];
        assert!(tool.parameters["properties"]["capture"].is_object());
        let rules = serde_json::to_value(&agents[0].modes[0].permissions).unwrap();
        assert_eq!(rules[0]["action"], "allow");
        assert_eq!(rules[1]["action"], "ask");
        assert_eq!(rules[1]["args"][0]["matcher"]["value"], "private");
        assert!(invoke_with_shell(&host, "bash", private, |_| Ok("launch".into())).is_ok());
        for args in [
            r#"{"command":"produce","capture":"private"}"#,
            r#"{"command":"produce","media_type":"image/png"}"#,
            r#"{"command":"produce","capture":"private","media_type":"image/PNG"}"#,
            r#"{"command":"produce","capture":"private","media_type":"image/png;foo=bar"}"#,
        ] {
            assert!(invoke_with_shell(&host, "bash", args, |_| panic!("must not launch")).is_err());
        }
    }

    #[test]
    fn missing_shell_ports_degrade_catalog_and_never_invoke_host() {
        for (family, name) in [
            (OsFamily::Windows, "pwsh"),
            (OsFamily::Unix, "bash"),
            (OsFamily::Other, "fixture"),
        ] {
            for capabilities in [
                vec![],
                vec!["host-info".into(), "variable-get".into()],
                vec!["shell".into()],
            ] {
                let mut host = host(family);
                host.capabilities = capabilities;
                host.description = Some("Opaque Host environment facts: λ.".into());
                let agent = describe(&host).unwrap().remove(0);
                assert_eq!(agent.name, "universal");
                assert!(agent.tools.is_empty());
                assert_eq!(agent.modes[0].name, "execute");
                assert_eq!(agent.modes[0].role, AgentRole::Both);
                assert!(agent.modes[0].permissions.is_empty());
                StaticCatalog::from_json(CATALOG)
                    .unwrap()
                    .verify_loaded(core::slice::from_ref(&agent))
                    .unwrap();
                assert!(
                    !agent.modes[0]
                        .prompt
                        .contains("Use the advertised Host shell")
                );
                let rules: Vec<Rule> = agent.variables.extract("rules").unwrap().unwrap();
                assert!(
                    rules
                        .iter()
                        .any(|r| r.description.contains("Shell execution is unavailable")
                            && r.description.contains("do not claim"))
                );
                let hints: Vec<Hint> = agent.variables.extract("hints").unwrap().unwrap();
                assert!(hints.iter().any(|hint| hint.name == "shell_unavailable"));
                assert!(!hints.iter().any(|hint| hint.name == "shell_syntax"));
                assert!(hints.iter().any(|hint| hint.name == "host_environment"
                    && Some(&hint.description) == host.description.as_ref()));
                assert!(
                    agent
                        .variables
                        .get("description")
                        .unwrap()
                        .as_str()
                        .unwrap()
                        .contains("Shell execution is unavailable")
                );
                for arguments in [r#"{"command":"ok"}"#, "not JSON"] {
                    assert_eq!(
                        invoke_with_shell(&host, name, arguments, |_| {
                            panic!("unlinked shell reached Host")
                        })
                        .unwrap_err(),
                        SHELL_UNAVAILABLE,
                    );
                }
            }
        }
    }

    #[test]
    fn unavailable_shell_does_not_require_a_shell_identity() {
        let mut host = host(OsFamily::Other);
        host.shell.clear();
        host.capabilities.clear();
        assert!(describe(&host).unwrap()[0].tools.is_empty());
        assert_eq!(
            invoke_with_shell(&host, "bash", "{}", |_| {
                panic!("unlinked shell reached Host")
            })
            .unwrap_err(),
            SHELL_UNAVAILABLE
        );
    }

    #[test]
    fn build_process_spec_uses_utf8_preamble_on_windows_and_dash_c_on_unix() {
        let mut win = host(OsFamily::Windows);
        win.shell = "C:\\Program Files\\PowerShell\\7\\pwsh.exe".into();
        let spec = build_process_spec(&win, "echo hi", Some("sub".into()), false);
        assert_eq!(spec.program, win.shell);
        assert_eq!(spec.cwd.as_deref(), Some("sub"));
        assert!(!spec.private);
        assert_eq!(
            spec.args[..4],
            ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command"]
        );
        assert!(spec.args[4].contains("[Console]::OutputEncoding"));
        assert!(spec.args[4].ends_with("\necho hi"));

        let mut unix = host(OsFamily::Unix);
        unix.shell = "/bin/bash".into();
        let spec = build_process_spec(&unix, "echo hi", None, true);
        assert_eq!(spec.program, "/bin/bash");
        assert_eq!(spec.args, ["-c", "echo hi"]);
        assert!(spec.private);
    }

    #[test]
    fn session_variables_are_not_shell_parameters() {
        let host = host(OsFamily::Unix);
        let agent = describe(&host).unwrap().remove(0);
        let parameters = &agent.tools[0].parameters;
        let properties = parameters["properties"].as_object().unwrap();
        assert_eq!(properties.len(), 3);
        for key in ["command", "cwd", "yield_ms"] {
            assert!(
                properties.contains_key(key),
                "missing shell parameter: {key}"
            );
        }
        assert_eq!(parameters["additionalProperties"], false);
        for arguments in [
            r#"{"command":"ok","variables":["example"]}"#,
            r#"{"command":"ok","env":{"example":"value"}}"#,
        ] {
            assert_eq!(
                invoke_with_shell(&host, "bash", arguments, |_| {
                    panic!("unexpected shell parameter reached Host")
                })
                .unwrap_err(),
                "unknown shell argument"
            );
        }
    }

    #[test]
    fn wrong_host_name_and_exact_arguments_never_reach_capability() {
        for (family, name, args) in [
            (OsFamily::Windows, "bash", r#"{"command":"ok"}"#),
            (OsFamily::Unix, "pwsh", r#"{"command":"ok"}"#),
            (OsFamily::Other, "bash", r#"{"command":"ok"}"#),
            (OsFamily::Unix, "shell", r#"{"command":"ok"}"#),
            (OsFamily::Unix, "bash", "{}"),
            (OsFamily::Unix, "bash", r#"{"command":""}"#),
            (OsFamily::Unix, "bash", r#"{"command":"ok","timeout_ms":0}"#),
            (
                OsFamily::Unix,
                "bash",
                r#"{"command":"ok","timeout_ms":1000}"#,
            ),
            (
                OsFamily::Unix,
                "bash",
                r#"{"command":"ok","timeout_ms":1.5}"#,
            ),
            (OsFamily::Unix, "bash", r#"{"command":"ok","extra":1}"#),
            (OsFamily::Unix, "bash", r#"{"command":"ok","cwd":null}"#),
        ] {
            assert!(
                invoke_with_shell(&host(family), name, args, |_| panic!(
                    "invalid request reached Host"
                ))
                .is_err()
            );
        }
    }
}
