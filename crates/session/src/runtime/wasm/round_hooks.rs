//! Discover, bind, and invoke optional `microcrab:agent/round` exports.
use super::RuntimeState;
use crate::Error;
use crate::runtime::execution::ToolFailure;
use microcrab_agent_types::RoundEdge;
use microcrab_agent_wit::{ROUND_INTERFACE, ROUND_INTERFACE_NAME, parse_semver};
use wasmtime::component::types::{Component, ComponentFunc, ComponentItem, Record, Type};
use wasmtime::component::{
    Accessor, ComponentType, Instance as ComponentInstance, Lift, Lower, TypedFunc,
};
use wasmtime::{Engine, Store};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RoundHookEvent {
    pub(crate) session_id: String,
    pub(crate) epoch_id: u64,
    pub(crate) turn_id: u64,
    pub(crate) round_id: u64,
    pub(crate) edge: RoundEdge,
    pub(crate) revision: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[repr(u8)]
#[component(enum)]
pub(super) enum WitRoundEdge {
    #[component(name = "before-round")]
    BeforeRound,
    #[component(name = "after-round")]
    AfterRound,
}

impl From<RoundEdge> for WitRoundEdge {
    fn from(value: RoundEdge) -> Self {
        match value {
            RoundEdge::BeforeRound => Self::BeforeRound,
            RoundEdge::AfterRound => Self::AfterRound,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[component(record)]
pub(super) struct WitRoundEvent {
    #[component(name = "session-id")]
    session_id: String,
    #[component(name = "epoch-id")]
    epoch_id: u64,
    #[component(name = "turn-id")]
    turn_id: u64,
    #[component(name = "round-id")]
    round_id: u64,
    edge: WitRoundEdge,
    revision: u64,
}

impl From<RoundHookEvent> for WitRoundEvent {
    fn from(value: RoundHookEvent) -> Self {
        Self {
            session_id: value.session_id,
            epoch_id: value.epoch_id,
            turn_id: value.turn_id,
            round_id: value.round_id,
            edge: value.edge.into(),
            revision: value.revision,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[component(record)]
pub(super) struct WitRoundFailure {
    code: String,
    message: String,
}

pub(super) type OnRoundFunc = TypedFunc<(WitRoundEvent,), (Result<(), WitRoundFailure>,)>;

pub(super) fn discover(component: &Component, engine: &Engine) -> Result<Option<String>, Error> {
    let Some(matched) = super::find_unique_agent_interface(
        component.exports(engine).map(|(name, _)| name),
        ROUND_INTERFACE_NAME,
        "export",
    )?
    else {
        return Ok(None);
    };
    let Some((_, version)) = matched.split_once('@') else {
        return Err(invalid(&matched));
    };
    if parse_semver(version).is_none_or(|ver| ver < (0, 13, 1)) {
        return Err(invalid(&matched));
    }
    let Some(export) = component.get_export(engine, &matched) else {
        return Ok(None);
    };
    let ComponentItem::ComponentInstance(interface) = export.ty else {
        return Err(invalid(&matched));
    };
    match interface.get_export(engine, "on-round").map(|item| item.ty) {
        Some(ComponentItem::ComponentFunc(function)) if matches_signature(&function) => {
            Ok(Some(matched))
        }
        _ => Err(invalid(&matched)),
    }
}

pub(super) fn bind(
    store: &mut Store<RuntimeState>,
    instance: &ComponentInstance,
    round_interface: &str,
) -> wasmtime::Result<OnRoundFunc> {
    let interface = instance
        .get_export_index(&mut *store, None, round_interface)
        .ok_or_else(|| {
            wasmtime::Error::msg(format!("missing Agent round interface {round_interface}"))
        })?;
    let export = instance
        .get_export_index(&mut *store, Some(&interface), "on-round")
        .ok_or_else(|| wasmtime::Error::msg("missing round on-round export"))?;
    instance.get_typed_func(store, export)
}

pub(super) async fn call_on_round(
    func: OnRoundFunc,
    accessor: &Accessor<RuntimeState>,
    event: RoundHookEvent,
) -> wasmtime::Result<Result<(), WitRoundFailure>> {
    let wire_event: WitRoundEvent = event.into();
    let (result,) = func.call_concurrent(accessor, (wire_event,)).await?;
    Ok(result)
}

pub(super) fn map_guest_failure(failure: WitRoundFailure) -> Error {
    let tool_failure = ToolFailure::failed(failure.code, failure.message);
    match tool_failure.validate() {
        Ok(()) => Error::ToolFailure(tool_failure),
        Err(err) => err,
    }
}

fn invalid(interface: &str) -> Error {
    Error::Wasm(
        format!("Agent round export `{interface}` does not match `{ROUND_INTERFACE}` contract")
            .into(),
    )
}

fn matches_signature(function: &ComponentFunc) -> bool {
    if !function.async_() || function.params().len() != 1 || function.results().len() != 1 {
        return false;
    }
    let Some(("event", Type::Record(event))) = function.params().next() else {
        return false;
    };
    let mut fields = event.fields();
    let Some(f0) = fields.next() else {
        return false;
    };
    let Some(f1) = fields.next() else {
        return false;
    };
    let Some(f2) = fields.next() else {
        return false;
    };
    let Some(f3) = fields.next() else {
        return false;
    };
    let Some(f4) = fields.next() else {
        return false;
    };
    let Some(f5) = fields.next() else {
        return false;
    };
    if fields.next().is_some() {
        return false;
    }
    let Type::Enum(edge_enum) = f4.ty else {
        return false;
    };
    let valid_event = f0.name == "session-id"
        && f0.ty == Type::String
        && f1.name == "epoch-id"
        && f1.ty == Type::U64
        && f2.name == "turn-id"
        && f2.ty == Type::U64
        && f3.name == "round-id"
        && f3.ty == Type::U64
        && f4.name == "edge"
        && edge_enum.names().eq(["before-round", "after-round"])
        && f5.name == "revision"
        && f5.ty == Type::U64;
    if !valid_event {
        return false;
    }
    let Some(Type::Result(result)) = function.results().next() else {
        return false;
    };
    if result.ok().is_some() {
        return false;
    }
    let Some(Type::Record(failure)) = result.err() else {
        return false;
    };
    record_fields(
        &failure,
        &[("code", Type::String), ("message", Type::String)],
    )
}

fn record_fields(record: &Record, expected: &[(&str, Type)]) -> bool {
    record
        .fields()
        .map(|field| (field.name, field.ty))
        .eq(expected.iter().cloned())
}
