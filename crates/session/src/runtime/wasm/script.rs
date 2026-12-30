//! Unified `microcrab:session/session@0.6.0` Rhai runtime for `SessionState` and Core `Builtin`s.
//!
//! Permissions stay anchored to Tool admission (`AgentInit` for `init`, admitted Tool call for `invoke`).
//! This engine validates AST and runtime calls per lifecycle phase, and
//! restricts execution strictly to `SessionState` and Core Session `Builtin` primitives (never External/Server tools).
mod builtins;

use super::{
    CancelOnDrop, Phase, RuntimeState,
    microcrab::session::session::{ErrorCode, SessionError},
    references,
};
use crate::Error;
use crate::state::wasm::SessionBinding;
use rhai::{
    AST, ASTNode, Dynamic, Engine, EvalAltResult, Expr, Module, Scope,
    serde::{from_dynamic, to_dynamic},
};
use serde_json::Value;
use std::cell::RefCell;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Instant;
use tokio_util::sync::CancellationToken;
use wasmtime::{
    Engine as WasmEngine, StoreContextMut,
    component::{Linker, types::ComponentItem},
};

const MAX_RHAI_OPERATIONS: u64 = 50_000;
const MAX_RHAI_CALL_LEVELS: usize = 32;
const MAX_RHAI_EXPR_DEPTH: usize = 32;
const MAX_RHAI_ARRAY_SIZE: usize = 4096;
const MAX_RHAI_MAP_SIZE: usize = 4096;
const MAX_RHAI_STRING_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ScriptProfile {
    Standard,
    Creation,
    TurnCompletion,
    Slash,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CapabilityGroup {
    VarsReadWrite,
    CallFacts,
    RefsRead,
    RefsReadAndMount,
    RefsSharedWrite,
    StateRead,
    TurnCompletionFacts,
    RoundSnapshot,
    SessionControlBuiltin,
    AgentWake,
    SelfCompact,
    SessionRename,
    ModeSwitch,
    ConditionalConfirmation,
    ControlModel,
    SlashDirective,
    MutationSeedInit,
    MutationProof,
    VaultEngine,
}

#[derive(Clone)]
pub(super) struct ScriptRuntimeContext {
    pub(super) phase: Phase,
    pub(super) profile: ScriptProfile,
    pub(super) binding: Option<SessionBinding>,
    pub(super) tool_context: Option<super::ToolContext>,
    pub(super) references: Option<references::Ingress>,
    pub(super) mutation_owner: Option<Arc<super::MutationOwner>>,
    pub(super) mutation_scope: Option<super::MutationScope>,
    pub(super) round_snapshot: Option<crate::runtime::round_snapshot::RoundSnapshotHandle>,
    pub(super) staged_round_vars:
        Option<Arc<Mutex<crate::runtime::round_snapshot::StagedRoundVars>>>,
    pub(super) staged_wake: Option<Arc<Mutex<Option<crate::runtime::lifecycle::StagedWakeIntent>>>>,
    pub(super) turn_completion_facts: Option<crate::runtime::lifecycle::TurnCompletionFacts>,
    pub(super) slash_batch_facts: Option<crate::runtime::slash::SlashBatchFacts>,
    pub(super) slash_read_only: bool,
    pub(super) host: Option<Arc<dyn microcrab_host_api::Host>>,
    pub(super) runtime: Option<tokio::runtime::Handle>,
    pub(super) cancellation: CancellationToken,
    pub(super) epoch_cancellation: CancellationToken,
    pub(super) waited_ns: u64,
}

thread_local! {
    static ACTIVE_SCRIPT_CTX: RefCell<Option<ScriptRuntimeContext>> = const { RefCell::new(None) };
}

struct ContextGuard {
    previous: Option<ScriptRuntimeContext>,
}

impl ContextGuard {
    fn enter(ctx: ScriptRuntimeContext) -> Self {
        let previous = ACTIVE_SCRIPT_CTX.with(|slot| slot.borrow_mut().replace(ctx));
        Self { previous }
    }
}

impl Drop for ContextGuard {
    fn drop(&mut self) {
        ACTIVE_SCRIPT_CTX.with(|slot| {
            *slot.borrow_mut() = self.previous.take();
        });
    }
}

fn with_ctx<R>(
    group: CapabilityGroup,
    f: impl FnOnce(&mut ScriptRuntimeContext) -> Result<R, ScriptFault>,
) -> Result<R, Box<EvalAltResult>> {
    ACTIVE_SCRIPT_CTX.with(|slot| {
        let mut borrow = slot.borrow_mut();
        let ctx = borrow.as_mut().ok_or_else(|| {
            ScriptFault::unavailable("no active Session script context").into_rhai()
        })?;
        check_capability(ctx.phase, ctx.profile, group).map_err(ScriptFault::into_rhai)?;
        f(ctx).map_err(ScriptFault::into_rhai)
    })
}

#[derive(Debug)]
struct ScriptFault {
    code: ErrorCode,
    message: String,
}

impl ScriptFault {
    fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
    fn unavailable(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Unavailable, message)
    }
    fn denied(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Denied, message)
    }
    fn invalid(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidArgument, message)
    }
    fn limit(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Limit, message)
    }
    fn cancelled(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Cancelled, message)
    }
    fn from_session_error(err: Error) -> Self {
        match err {
            Error::Cancelled => Self::cancelled("operation cancelled"),
            Error::Limit(limit) => Self::limit(limit.safe_message()),
            Error::Denied(reason) => {
                Self::denied(reason.public_reason().unwrap_or("permission denied"))
            }
            Error::Closed
            | Error::Busy
            | Error::ProviderTimeout
            | Error::ProviderIdleTimeout(_)
            | Error::Transport
            | Error::TransportFailure(_)
            | Error::ProviderStatus { .. }
            | Error::Provider(_)
            | Error::Protocol(_)
            | Error::Io(_) => Self::unavailable(err.to_string()),
            other => Self::invalid(other.to_string()),
        }
    }
    fn into_rhai(self) -> Box<EvalAltResult> {
        let tag = match self.code {
            ErrorCode::Absent => "ABSENT",
            ErrorCode::Unavailable => "UNAVAILABLE",
            ErrorCode::Denied => "DENIED",
            ErrorCode::InvalidArgument => "INVALID_ARGUMENT",
            ErrorCode::Limit => "LIMIT",
            ErrorCode::Cancelled => "CANCELLED",
            ErrorCode::ScriptError => "SCRIPT_ERROR",
        };
        Box::new(EvalAltResult::ErrorRuntime(
            Dynamic::from(format!("{tag}:{}", self.message)),
            rhai::Position::NONE,
        ))
    }
    fn from_rhai(err: EvalAltResult) -> SessionError {
        if let EvalAltResult::ErrorRuntime(ref val, _) = err
            && let Ok(text) = val.clone().into_string()
            && let Some((tag, msg)) = text.split_once(':')
        {
            let code = match tag {
                "ABSENT" => ErrorCode::Absent,
                "UNAVAILABLE" => ErrorCode::Unavailable,
                "DENIED" => ErrorCode::Denied,
                "INVALID_ARGUMENT" => ErrorCode::InvalidArgument,
                "LIMIT" => ErrorCode::Limit,
                "CANCELLED" => ErrorCode::Cancelled,
                _ => ErrorCode::ScriptError,
            };
            return SessionError {
                code,
                message: msg.to_owned(),
            };
        }
        match err {
            EvalAltResult::ErrorTooManyOperations(_) => SessionError {
                code: ErrorCode::Limit,
                message: "Rhai script exceeded maximum operation limit".into(),
            },
            EvalAltResult::ErrorTerminated(_, _) => SessionError {
                code: ErrorCode::Cancelled,
                message: "Rhai script terminated".into(),
            },
            other => SessionError {
                code: ErrorCode::ScriptError,
                message: other.to_string(),
            },
        }
    }
}

fn check_capability(
    phase: Phase,
    profile: ScriptProfile,
    group: CapabilityGroup,
) -> Result<(), ScriptFault> {
    if phase == Phase::Slash || profile == ScriptProfile::Slash {
        return match group {
            CapabilityGroup::VarsReadWrite
            | CapabilityGroup::StateRead
            | CapabilityGroup::RefsRead
            | CapabilityGroup::ControlModel
            | CapabilityGroup::SlashDirective
            | CapabilityGroup::VaultEngine => Ok(()),
            _ => Err(ScriptFault::denied(
                "Session script access during slash is restricted to control-plane primitives",
            )),
        };
    }
    if phase == Phase::Travel {
        return match group {
            CapabilityGroup::MutationProof => Ok(()),
            _ => Err(ScriptFault::denied(
                "Session script access during mutation travel is restricted to mutation proof actions",
            )),
        };
    }
    if phase == Phase::Round {
        return match group {
            CapabilityGroup::RoundSnapshot
            | CapabilityGroup::VarsReadWrite
            | CapabilityGroup::StateRead
            | CapabilityGroup::RefsRead
            | CapabilityGroup::MutationProof
            | CapabilityGroup::VaultEngine => Ok(()),
            _ => Err(ScriptFault::denied(
                "action is not allowed during round hooks",
            )),
        };
    }
    match group {
        CapabilityGroup::RoundSnapshot => Err(ScriptFault::denied(
            "round snapshot access is only allowed during round hooks",
        )),
        CapabilityGroup::MutationSeedInit => {
            if phase == Phase::Init {
                Ok(())
            } else {
                Err(ScriptFault::denied(
                    "mutation::init_seed is only allowed during init",
                ))
            }
        }
        CapabilityGroup::ConditionalConfirmation => {
            if phase == Phase::Invoke {
                Ok(())
            } else {
                Err(ScriptFault::denied(
                    "session::confirm_conditional is only allowed during invoke",
                ))
            }
        }
        CapabilityGroup::AgentWake => {
            if phase == Phase::Lifecycle && profile == ScriptProfile::TurnCompletion {
                Ok(())
            } else {
                Err(ScriptFault::denied(
                    "session::request_wake is only allowed during before-turn-complete",
                ))
            }
        }
        CapabilityGroup::ControlModel => {
            if phase == Phase::Lifecycle && profile == ScriptProfile::TurnCompletion {
                Ok(())
            } else {
                Err(ScriptFault::denied(
                    "session::decision and session::generate are only allowed during slash or before-turn-complete",
                ))
            }
        }
        CapabilityGroup::SlashDirective => Err(ScriptFault::denied(
            "slash::batch_facts is only allowed during the slash phase",
        )),
        CapabilityGroup::TurnCompletionFacts => {
            if phase == Phase::Lifecycle && profile == ScriptProfile::TurnCompletion {
                Ok(())
            } else {
                Err(ScriptFault::denied(
                    "state::turn_facts is only allowed during before-turn-complete",
                ))
            }
        }
        CapabilityGroup::SelfCompact => {
            if phase == Phase::Invoke {
                Ok(())
            } else {
                Err(ScriptFault::denied(
                    "session::request_compact is only allowed during invoke",
                ))
            }
        }
        CapabilityGroup::SessionRename => {
            if phase == Phase::Invoke {
                Ok(())
            } else {
                Err(ScriptFault::denied(
                    "session::rename is only allowed during invoke",
                ))
            }
        }
        CapabilityGroup::ModeSwitch => {
            if phase == Phase::Lifecycle {
                Err(ScriptFault::denied(
                    "session::switch_mode is not allowed during lifecycle hooks",
                ))
            } else {
                Ok(())
            }
        }
        CapabilityGroup::CallFacts => {
            if phase == Phase::Lifecycle {
                Err(ScriptFault::denied(
                    "vars::call_facts is not allowed during lifecycle hooks",
                ))
            } else {
                Ok(())
            }
        }
        CapabilityGroup::RefsSharedWrite if profile == ScriptProfile::Creation => {
            Err(ScriptFault::denied(
                "shared reference writes require a committed Session; use a local mount during creation",
            ))
        }
        CapabilityGroup::SessionControlBuiltin
        | CapabilityGroup::MutationProof
        | CapabilityGroup::VarsReadWrite
        | CapabilityGroup::RefsRead
        | CapabilityGroup::RefsReadAndMount
        | CapabilityGroup::RefsSharedWrite
        | CapabilityGroup::StateRead
        | CapabilityGroup::VaultEngine => Ok(()),
    }
}

fn classify_call(ns: &str, name: &str) -> Result<CapabilityGroup, ScriptFault> {
    match (ns, name) {
        ("vars", "call_facts") => Ok(CapabilityGroup::CallFacts),
        (
            "vars",
            "has" | "get" | "get_all" | "metadata" | "set" | "set_scoped" | "remove" | "change",
        ) => Ok(CapabilityGroup::VarsReadWrite),
        ("refs", "list" | "expand") => Ok(CapabilityGroup::RefsRead),
        ("refs", "refresh" | "mount_host" | "mount_inline") => {
            Ok(CapabilityGroup::RefsReadAndMount)
        }
        ("refs", "create" | "create_base64" | "remove") => Ok(CapabilityGroup::RefsSharedWrite),
        ("round", "fields" | "grep" | "text" | "patch") => Ok(CapabilityGroup::RoundSnapshot),
        ("vault", "inspect_text" | "mask_text" | "mask_snapshot") => {
            Ok(CapabilityGroup::VaultEngine)
        }
        ("state", "mode" | "session_id") => Ok(CapabilityGroup::StateRead),
        ("state", "turn_facts") => Ok(CapabilityGroup::TurnCompletionFacts),
        ("session", "random_bytes" | "now_unix_ms") => Ok(CapabilityGroup::VarsReadWrite),
        ("session", "confirm_conditional") => Ok(CapabilityGroup::ConditionalConfirmation),
        ("session", "decision" | "generate") => Ok(CapabilityGroup::ControlModel),
        ("slash", "batch_facts") => Ok(CapabilityGroup::SlashDirective),
        ("session", "request_wake") => Ok(CapabilityGroup::AgentWake),
        ("session", "request_compact") => Ok(CapabilityGroup::SelfCompact),
        ("session", "rename") => Ok(CapabilityGroup::SessionRename),
        ("session", "switch_mode") => Ok(CapabilityGroup::ModeSwitch),
        ("session", "capture_file") => Ok(CapabilityGroup::SessionControlBuiltin),
        ("session", "delegate" | "job" | "send_message" | "report" | "sleep") => {
            Ok(CapabilityGroup::SessionControlBuiltin)
        }
        ("mutation", "init_seed") => Ok(CapabilityGroup::MutationSeedInit),
        (
            "mutation",
            "seed" | "controlled_state" | "observe_path" | "reserve_evidence" | "capture_evidence"
            | "put_evidence" | "read_evidence" | "register_intent" | "submit_checkpoint",
        ) => Ok(CapabilityGroup::MutationProof),
        _ => Err(ScriptFault::denied(format!(
            "unknown or disallowed Session script call `{ns}::{name}`"
        ))),
    }
}

fn validate_ast(ast: &AST, phase: Phase, profile: ScriptProfile) -> Result<(), ScriptFault> {
    let mut rejected: Option<ScriptFault> = None;
    ast.walk(&mut |nodes| {
        if let Some(ASTNode::Expr(Expr::FnCall(call, _))) = nodes.last()
            && !call.namespace.is_empty()
        {
            let ns = call
                .namespace
                .path
                .iter()
                .map(|ident| ident.as_str())
                .collect::<Vec<_>>()
                .join("::");
            match classify_call(&ns, call.name.as_str())
                .and_then(|group| check_capability(phase, profile, group))
            {
                Ok(()) => {}
                Err(err) => {
                    rejected = Some(err);
                    return false;
                }
            }
        }
        true
    });
    match rejected {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

static SHARED_ENGINE: LazyLock<Arc<Engine>> = LazyLock::new(|| {
    let mut engine = Engine::new();
    engine.set_max_operations(MAX_RHAI_OPERATIONS);
    engine.set_max_call_levels(MAX_RHAI_CALL_LEVELS);
    engine.set_max_expr_depths(MAX_RHAI_EXPR_DEPTH, MAX_RHAI_EXPR_DEPTH);
    engine.set_max_array_size(MAX_RHAI_ARRAY_SIZE);
    engine.set_max_map_size(MAX_RHAI_MAP_SIZE);
    engine.set_max_string_size(MAX_RHAI_STRING_BYTES);

    // Disable dynamic eval, prints, and function-pointer reflection symbols.
    for symbol in ["eval", "print", "debug", "Fn", "call"] {
        engine.disable_symbol(symbol);
    }
    engine.on_print(|_| {});
    engine.on_debug(|_, _, _| {});

    engine.register_fn("utf8_byte_len", |text: &str| -> i64 {
        i64::try_from(text.len()).unwrap_or(i64::MAX)
    });
    engine.register_fn(
        "utf8_truncate_prefix",
        |text: &str, max_bytes: i64| -> String {
            if max_bytes <= 0 {
                return String::new();
            }
            let max = usize::try_from(max_bytes).unwrap_or(usize::MAX);
            if text.len() <= max {
                return text.to_owned();
            }
            let mut end = max;
            while end > 0 && !text.is_char_boundary(end) {
                end -= 1;
            }
            text[..end].to_owned()
        },
    );
    engine.register_fn(
        "utf8_truncate_tail",
        |text: &str, max_bytes: i64| -> String {
            if max_bytes <= 0 {
                return String::new();
            }
            let max = usize::try_from(max_bytes).unwrap_or(usize::MAX);
            if text.len() <= max {
                return text.to_owned();
            }
            let mut start = text.len().saturating_sub(max);
            while start < text.len() && !text.is_char_boundary(start) {
                start += 1;
            }
            text[start..].to_owned()
        },
    );

    let mut vars = Module::new();
    builtins::register_vars(&mut vars);
    engine.register_static_module("vars", vars.into());

    let mut refs = Module::new();
    builtins::register_refs(&mut refs);
    engine.register_static_module("refs", refs.into());

    let mut state = Module::new();
    builtins::register_state(&mut state);
    engine.register_static_module("state", state.into());

    let mut session = Module::new();
    builtins::register_session(&mut session);
    engine.register_static_module("session", session.into());

    let mut mutation = Module::new();
    builtins::register_mutation(&mut mutation);
    engine.register_static_module("mutation", mutation.into());

    let mut round = Module::new();
    builtins::register_round(&mut round);
    engine.register_static_module("round", round.into());

    let mut slash = Module::new();
    builtins::register_slash(&mut slash);
    engine.register_static_module("slash", slash.into());

    let mut vault = Module::new();
    builtins::register_vault(&mut vault);
    engine.register_static_module("vault", vault.into());

    Arc::new(engine)
});

pub(super) fn valid_import(name: &str, item: &ComponentItem, engine: &WasmEngine) -> bool {
    let expected_func = "eval-rhai";
    let ComponentItem::ComponentInstance(interface) = item else {
        return false;
    };
    let mut eval_func = None;
    for (export_name, export) in interface.exports(engine) {
        match (export_name, export.ty) {
            (n, ComponentItem::ComponentFunc(func))
                if n == expected_func && eval_func.is_none() =>
            {
                eval_func = Some(func);
            }
            ("error-code" | "session-error", ComponentItem::Type(_)) => {}
            _ => return false,
        }
    }
    let Some(func) = eval_func else {
        return false;
    };
    let mut dummy = Linker::<RuntimeState>::new(engine);
    if link(&mut dummy, name).is_err() {
        return false;
    }
    let params: Vec<_> = func.params().map(|(_, ty)| ty).collect();
    let matches_params = params.len() == 2
        && params[0] == wasmtime::component::Type::String
        && matches!(
            &params[1],
            wasmtime::component::Type::Option(opt) if opt.ty() == wasmtime::component::Type::String
        );
    let results: Vec<_> = func.results().collect();
    matches_params
        && results.len() == 1
        && matches!(results[0], wasmtime::component::Type::Result(_))
}

fn eval_call(
    mut caller: StoreContextMut<'_, RuntimeState>,
    script: String,
    args_json: Option<String>,
) -> Result<String, SessionError> {
    let max_in = caller.data().max_input_bytes;
    let max_out = caller.data().max_output_bytes;
    let in_bytes = script
        .len()
        .saturating_add(args_json.as_ref().map_or(0, String::len));
    if crate::budget::check(crate::LimitKind::ToolArguments, in_bytes, max_in).is_err() {
        return bound_result(
            Err(SessionError {
                code: ErrorCode::Limit,
                message: "session script input byte limit exceeded".into(),
            }),
            max_out,
        );
    }
    let phase = if caller
        .data()
        .mutation_scope
        .as_ref()
        .is_some_and(|scope| scope.is_travel())
    {
        Phase::Travel
    } else if caller.data().round_snapshot.is_some() {
        Phase::Round
    } else if caller.data().script_profile == ScriptProfile::Slash {
        Phase::Slash
    } else {
        caller
            .data()
            .tool_context
            .as_ref()
            .map(|ctx| {
                if ctx.subject.is_tool() {
                    Phase::Invoke
                } else if ctx.subject.is_lifecycle() {
                    Phase::Lifecycle
                } else {
                    Phase::Init
                }
            })
            .unwrap_or(Phase::Init)
    };
    let mutation_owner = caller
        .data()
        .mutation_scope
        .as_ref()
        .map(|scope| scope.owner().clone())
        .or_else(|| {
            caller
                .data()
                .tool_context
                .as_ref()
                .and_then(|tc| tc.state.mutation_owner())
        });
    let ctx = ScriptRuntimeContext {
        phase,
        profile: caller.data().script_profile,
        binding: caller.data().binding.clone(),
        tool_context: caller.data().tool_context.clone(),
        references: caller.data().references.clone(),
        mutation_owner,
        mutation_scope: caller.data().mutation_scope.clone(),
        round_snapshot: caller.data().round_snapshot.clone(),
        staged_round_vars: caller.data().staged_round_vars.clone(),
        staged_wake: caller.data().staged_wake.clone(),
        turn_completion_facts: caller.data().turn_completion_facts.clone(),
        slash_batch_facts: caller.data().slash_batch_facts.clone(),
        slash_read_only: caller.data().slash_read_only,
        host: caller.data().host.clone(),
        runtime: caller.data().runtime.clone(),
        cancellation: caller.data().cancellation.clone(),
        epoch_cancellation: caller.data().epoch_cancellation.clone(),
        waited_ns: 0,
    };
    let (reply, waited_ns) = match evaluate_script(ctx, &script, args_json.as_deref()) {
        Ok((json, waited)) => (Ok(json), waited),
        Err((err, waited)) => (Err(err), waited),
    };
    if waited_ns > 0 {
        caller.data_mut().deadline += std::time::Duration::from_nanos(waited_ns);
    }
    bound_result(reply, max_out)
}

pub(super) fn link(linker: &mut Linker<RuntimeState>, interface: &str) -> wasmtime::Result<()> {
    let mut instance = linker.instance(interface)?;
    instance.func_wrap(
        "eval-rhai",
        |caller: StoreContextMut<'_, RuntimeState>,
         (script, args_json): (String, Option<String>)| {
            Ok((eval_call(caller, script, args_json),))
        },
    )?;
    Ok(())
}

fn bound_result(
    result: Result<String, SessionError>,
    limit: usize,
) -> Result<String, SessionError> {
    let result = match result {
        Ok(value) => {
            if crate::budget::check(crate::LimitKind::WasmBytes, value.len(), limit).is_err() {
                Err(SessionError {
                    code: ErrorCode::Limit,
                    message: "session script response byte limit exceeded".into(),
                })
            } else {
                Ok(value)
            }
        }
        Err(err) => Err(err),
    };
    result.map_err(|mut err| {
        if crate::budget::check(crate::LimitKind::WasmBytes, err.message.len(), limit).is_err() {
            err.message.clear();
        }
        err
    })
}

fn evaluate_script(
    mut ctx: ScriptRuntimeContext,
    script: &str,
    args_json: Option<&str>,
) -> Result<(String, u64), (SessionError, u64)> {
    let phase = ctx.phase;
    if ctx.profile != ScriptProfile::Slash {
        if phase == Phase::Init
            || (phase == Phase::Lifecycle
                && ctx.tool_context.as_ref().is_some_and(|tc| {
                    matches!(&tc.subject, crate::policy::InvocationSubject::AgentLifecycle { event, .. }
                        if event == microcrab_agent_types::LifecycleEventKind::BeforeEnterEpoch.as_str())
                        && tc.state.agent_initialization_pending()
                }))
        {
            ctx.profile = ScriptProfile::Creation;
        } else if phase == Phase::Lifecycle
            && ctx.tool_context.as_ref().is_some_and(|tc| {
                matches!(&tc.subject, crate::policy::InvocationSubject::AgentLifecycle { event, .. }
                    if event == microcrab_agent_types::LifecycleEventKind::BeforeTurnComplete.as_str())
            })
        {
            ctx.profile = ScriptProfile::TurnCompletion;
        }
    }
    let profile = ctx.profile;
    if ctx.cancellation.is_cancelled() || ctx.epoch_cancellation.is_cancelled() {
        return Err((
            SessionError {
                code: ErrorCode::Cancelled,
                message: "script evaluation cancelled".into(),
            },
            0,
        ));
    }
    let args_value: Value = match args_json {
        Some(raw) if !raw.trim().is_empty() => serde_json::from_str(raw).map_err(|e| {
            (
                SessionError {
                    code: ErrorCode::InvalidArgument,
                    message: format!("invalid args-json: {e}"),
                },
                0,
            )
        })?,
        _ => Value::Object(Default::default()),
    };
    let engine = SHARED_ENGINE.clone();
    let ast = match cached_vault_ast(script) {
        Some(ast) => ast,
        None => Arc::new(engine.compile(script).map_err(|e| {
            (
                SessionError {
                    code: ErrorCode::ScriptError,
                    message: e.to_string(),
                },
                0,
            )
        })?),
    };
    if let Err(fault) = validate_ast(&ast, phase, profile) {
        return Err((
            SessionError {
                code: fault.code,
                message: fault.message,
            },
            0,
        ));
    }
    let args_dynamic = to_dynamic(args_value).map_err(|e| {
        (
            SessionError {
                code: ErrorCode::InvalidArgument,
                message: e.to_string(),
            },
            0,
        )
    })?;
    let mut scope = Scope::new();
    scope.push("args", args_dynamic);

    let _guard = ContextGuard::enter(ctx);
    let eval_result = engine.eval_ast_with_scope::<Dynamic>(&mut scope, &ast);
    let waited =
        ACTIVE_SCRIPT_CTX.with(|slot| slot.borrow().as_ref().map_or(0, |active| active.waited_ns));
    let output = eval_result.map_err(|e| (ScriptFault::from_rhai(*e), waited))?;
    let json_val: Value = from_dynamic(&output).map_err(|e| {
        (
            SessionError {
                code: ErrorCode::ScriptError,
                message: format!("script result is not JSON serializable: {e}"),
            },
            waited,
        )
    })?;
    let encoded = serde_json::to_string(&json_val).map_err(|e| {
        (
            SessionError {
                code: ErrorCode::ScriptError,
                message: e.to_string(),
            },
            waited,
        )
    })?;
    Ok((encoded, waited))
}

fn block_on_session<T: Send, F, Fut>(
    ctx: &mut ScriptRuntimeContext,
    op_label: &'static str,
    build: F,
) -> Result<T, ScriptFault>
where
    F: FnOnce(CancellationToken) -> Fut,
    Fut: std::future::Future<Output = Result<T, Error>> + Send,
{
    let runtime = ctx
        .runtime
        .clone()
        .ok_or_else(|| ScriptFault::unavailable("Session operations require a Tokio runtime"))?;
    let cancel = ctx.cancellation.child_token();
    let _drop_guard = CancelOnDrop(cancel.clone());
    let epoch = ctx.epoch_cancellation.clone();
    let started = Instant::now();
    let fut = build(cancel.clone());
    let out = super::block_on_host(&runtime, async {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(ScriptFault::cancelled(format!("{op_label} cancelled"))),
            _ = epoch.cancelled() => Err(ScriptFault::cancelled(format!("{op_label} cancelled"))),
            res = fut => res.map_err(ScriptFault::from_session_error),
        }
    });
    let nanos = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    ctx.waited_ns = ctx.waited_ns.saturating_add(nanos);
    out
}

fn cached_vault_ast(script: &str) -> Option<Arc<AST>> {
    static INSPECT_AST: LazyLock<Option<Arc<AST>>> = LazyLock::new(|| {
        SHARED_ENGINE
            .compile("vault::inspect_text(args.text, args.rules)")
            .ok()
            .map(Arc::new)
    });
    static MASK_TEXT_AST: LazyLock<Option<Arc<AST>>> = LazyLock::new(|| {
        SHARED_ENGINE
            .compile("vault::mask_text(args.text, args.rules)")
            .ok()
            .map(Arc::new)
    });
    static MASK_SNAPSHOT_AST: LazyLock<Option<Arc<AST>>> = LazyLock::new(|| {
        SHARED_ENGINE
            .compile("vault::mask_snapshot(args.scope, args.rules)")
            .ok()
            .map(Arc::new)
    });
    match script {
        "vault::inspect_text(args.text, args.rules)" => INSPECT_AST.clone(),
        "vault::mask_text(args.text, args.rules)" => MASK_TEXT_AST.clone(),
        "vault::mask_snapshot(args.scope, args.rules)" => MASK_SNAPSHOT_AST.clone(),
        _ => None,
    }
}

#[cfg(test)]
#[path = "script/tests.rs"]
mod tests;
