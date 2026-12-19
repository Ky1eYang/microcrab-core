//! Discover, bind, and invoke optional `microcrab:agent/slash` exports.

use super::RuntimeState;
use crate::Error;
use crate::runtime::slash::{
    SlashArgSpec, SlashCommandSpec, SlashRequest, SlashTurnDirective, TurnContextVisibility,
};
use microcrab_agent_wit::{SLASH_INTERFACE, SLASH_INTERFACE_NAME, parse_semver};
use std::collections::HashSet;
use wasmtime::component::types::{Component, ComponentItem};
use wasmtime::component::{
    Accessor, ComponentType, Instance as ComponentInstance, Lift, Lower, TypedFunc,
};
use wasmtime::{Engine, Store};

const MAX_SLASH_COMMANDS: usize = 64;

#[expect(dead_code, reason = "Constructed via wasmtime::component::Lift")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[repr(u8)]
#[component(enum)]
pub(super) enum WitSlashVisibility {
    #[component(name = "ephemeral")]
    Ephemeral,
    #[component(name = "recorded")]
    Recorded,
}

impl From<WitSlashVisibility> for TurnContextVisibility {
    fn from(value: WitSlashVisibility) -> Self {
        match value {
            WitSlashVisibility::Ephemeral => Self::Ephemeral,
            WitSlashVisibility::Recorded => Self::Recorded,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[component(record)]
pub(super) struct WitSlashArgSpec {
    name: String,
    description: String,
    required: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[component(record)]
pub(super) struct WitSlashCommandSpec {
    name: String,
    description: String,
    usage: String,
    args: Vec<WitSlashArgSpec>,
    #[component(name = "allow-while-busy")]
    allow_while_busy: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[component(record)]
pub(super) struct WitSlashRequest {
    name: String,
    #[component(name = "raw-args")]
    raw_args: String,
    #[component(name = "epoch-id")]
    epoch_id: u64,
    #[component(name = "turn-id")]
    turn_id: u64,
    #[component(name = "session-busy")]
    session_busy: bool,
    #[component(name = "has-user-input")]
    has_user_input: bool,
    #[component(name = "batch-index")]
    batch_index: u32,
    #[component(name = "batch-len")]
    batch_len: u32,
}

impl From<SlashRequest> for WitSlashRequest {
    fn from(value: SlashRequest) -> Self {
        Self {
            name: value.name,
            raw_args: value.raw_args,
            epoch_id: value.epoch_id,
            turn_id: value.turn_id,
            session_busy: value.session_busy,
            has_user_input: value.has_user_input,
            batch_index: value.batch_index,
            batch_len: value.batch_len,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[component(record)]
pub(super) struct WitSlashDirectOutput {
    content: String,
    visibility: WitSlashVisibility,
}

#[derive(Clone, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[component(record)]
pub(super) struct WitSlashContinueLlm {
    prompt: String,
    preamble: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[component(variant)]
pub(super) enum WitSlashExecution {
    #[component(name = "direct-output")]
    DirectOutput(WitSlashDirectOutput),
    #[component(name = "continue-with-llm")]
    ContinueWithLlm(WitSlashContinueLlm),
    #[component(name = "rejected")]
    Rejected(String),
}

impl From<WitSlashExecution> for SlashTurnDirective {
    fn from(value: WitSlashExecution) -> Self {
        match value {
            WitSlashExecution::DirectOutput(out) => Self::SettleDirect {
                output: out.content,
                visibility: out.visibility.into(),
                rejected: false,
            },
            WitSlashExecution::ContinueWithLlm(cont) => Self::ContinueWithLlm {
                prompt: cont.prompt,
                preamble: cont.preamble,
            },
            WitSlashExecution::Rejected(reason) => Self::SettleDirect {
                output: reason,
                visibility: TurnContextVisibility::Ephemeral,
                rejected: true,
            },
        }
    }
}

pub(super) type ListCommandsFunc = TypedFunc<(), (Result<Vec<WitSlashCommandSpec>, String>,)>;
pub(super) type ExecuteSlashFunc =
    TypedFunc<(WitSlashRequest,), (Result<WitSlashExecution, String>,)>;

#[derive(Clone)]
pub(super) struct SlashFuncs {
    pub(super) list_commands: ListCommandsFunc,
    pub(super) execute_slash: ExecuteSlashFunc,
}

pub(super) fn discover(component: &Component, engine: &Engine) -> Result<Option<String>, Error> {
    let Some(matched) = super::find_unique_agent_interface(
        component.exports(engine).map(|(name, _)| name),
        SLASH_INTERFACE_NAME,
        "export",
    )?
    else {
        return Ok(None);
    };
    let Some((_, version)) = matched.split_once('@') else {
        return Err(invalid(&matched));
    };
    if parse_semver(version).is_none_or(|ver| ver < (0, 13, 3)) {
        return Err(invalid(&matched));
    }
    let Some(export) = component.get_export(engine, &matched) else {
        return Ok(None);
    };
    let ComponentItem::ComponentInstance(interface) = export.ty else {
        return Err(invalid(&matched));
    };
    let valid_list = matches!(
        interface.get_export(engine, "list-commands").map(|item| item.ty),
        Some(ComponentItem::ComponentFunc(func))
            if func.async_() && func.params().len() == 0 && func.results().len() == 1
    );
    let valid_exec = matches!(
        interface.get_export(engine, "execute-slash").map(|item| item.ty),
        Some(ComponentItem::ComponentFunc(func))
            if func.async_() && func.params().len() == 1 && func.results().len() == 1
    );
    if valid_list && valid_exec {
        Ok(Some(matched))
    } else {
        Err(invalid(&matched))
    }
}

pub(super) fn bind(
    store: &mut Store<RuntimeState>,
    instance: &ComponentInstance,
    slash_interface: &str,
) -> wasmtime::Result<SlashFuncs> {
    let interface = instance
        .get_export_index(&mut *store, None, slash_interface)
        .ok_or_else(|| {
            wasmtime::Error::msg(format!("missing Agent slash interface {slash_interface}"))
        })?;
    let list_export = instance
        .get_export_index(&mut *store, Some(&interface), "list-commands")
        .ok_or_else(|| wasmtime::Error::msg("missing slash list-commands export"))?;
    let exec_export = instance
        .get_export_index(&mut *store, Some(&interface), "execute-slash")
        .ok_or_else(|| wasmtime::Error::msg("missing slash execute-slash export"))?;
    Ok(SlashFuncs {
        list_commands: instance.get_typed_func(&mut *store, list_export)?,
        execute_slash: instance.get_typed_func(store, exec_export)?,
    })
}

pub(super) async fn call_list_commands(
    funcs: &SlashFuncs,
    accessor: &Accessor<RuntimeState>,
) -> wasmtime::Result<Result<Vec<WitSlashCommandSpec>, String>> {
    let (result,) = funcs.list_commands.call_concurrent(accessor, ()).await?;
    Ok(result)
}

pub(super) async fn call_execute_slash(
    funcs: &SlashFuncs,
    accessor: &Accessor<RuntimeState>,
    request: SlashRequest,
) -> wasmtime::Result<Result<WitSlashExecution, String>> {
    let wire: WitSlashRequest = request.into();
    let (result,) = funcs
        .execute_slash
        .call_concurrent(accessor, (wire,))
        .await?;
    Ok(result)
}

pub(super) fn validate_catalog(
    specs: Vec<WitSlashCommandSpec>,
) -> Result<Vec<SlashCommandSpec>, Error> {
    if specs.len() > MAX_SLASH_COMMANDS {
        return Err(Error::wasm(
            "agent slash command catalog exceeds maximum capacity",
        ));
    }
    let mut seen = HashSet::with_capacity(specs.len());
    let mut out = Vec::with_capacity(specs.len());
    for spec in specs {
        let name = spec.name;
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .enumerate()
                .all(|(idx, b)| b.is_ascii_alphanumeric() || (idx > 0 && (b == b'-' || b == b'_')))
        {
            return Err(Error::wasm("agent declared an invalid slash command name"));
        }
        if !seen.insert(name.to_ascii_lowercase()) {
            return Err(Error::wasm("agent declared duplicate slash commands"));
        }
        if spec.description.contains('\0') || spec.usage.contains('\0') {
            return Err(Error::wasm(
                "agent slash command metadata cannot contain NUL",
            ));
        }
        let mut args = Vec::with_capacity(spec.args.len());
        for arg in spec.args {
            if arg.name.trim().is_empty()
                || arg.name.contains('\0')
                || arg.description.contains('\0')
            {
                return Err(Error::wasm("agent slash arg spec invalid or contains NUL"));
            }
            args.push(SlashArgSpec {
                name: arg.name,
                description: arg.description,
                required: arg.required,
            });
        }
        out.push(SlashCommandSpec {
            name,
            description: spec.description,
            usage: spec.usage,
            args,
            allow_while_busy: spec.allow_while_busy,
        });
    }
    Ok(out)
}

fn invalid(interface: &str) -> Error {
    Error::Wasm(
        format!("Agent slash export `{interface}` does not match `{SLASH_INTERFACE}` contract")
            .into(),
    )
}
