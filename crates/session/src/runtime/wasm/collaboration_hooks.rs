//! Discover, bind, and invoke optional `microcrab:agent/collaboration` exports.
use super::RuntimeState;
use crate::Error;
pub(crate) use crate::runtime::collaboration::{ChildTurnOutcome, CollaborationEvent};
use crate::runtime::execution::ToolFailure;
use microcrab_agent_wit::{COLLABORATION_INTERFACE, COLLABORATION_INTERFACE_NAME, parse_semver};
use wasmtime::component::types::{Component, ComponentFunc, ComponentItem, Type};
use wasmtime::component::{
    Accessor, ComponentType, Instance as ComponentInstance, Lift, Lower, TypedFunc,
};
use wasmtime::{Engine, Store};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[repr(u8)]
#[component(enum)]
pub(super) enum WitChildTurnOutcome {
    #[component(name = "completed")]
    Completed,
    #[component(name = "cancelled")]
    Cancelled,
    #[component(name = "failed")]
    Failed,
}

impl From<ChildTurnOutcome> for WitChildTurnOutcome {
    fn from(value: ChildTurnOutcome) -> Self {
        match value {
            ChildTurnOutcome::Completed => Self::Completed,
            ChildTurnOutcome::Cancelled => Self::Cancelled,
            ChildTurnOutcome::Failed => Self::Failed,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[component(record)]
pub(super) struct WitChildCreatedEvent {
    #[component(name = "operation-id")]
    operation_id: String,
    #[component(name = "child-session-id")]
    child_session_id: String,
    #[component(name = "child-agent-id")]
    child_agent_id: Option<String>,
    #[component(name = "target-agent")]
    target_agent: String,
    mode: Option<String>,
    interaction: String,
}

#[derive(Clone, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[component(record)]
pub(super) struct WitChildTurnSettledEvent {
    #[component(name = "operation-id")]
    operation_id: String,
    #[component(name = "child-session-id")]
    child_session_id: String,
    #[component(name = "child-agent-id")]
    child_agent_id: Option<String>,
    #[component(name = "target-agent")]
    target_agent: String,
    #[component(name = "execution-id")]
    execution_id: u64,
    #[component(name = "turn-id")]
    turn_id: Option<u64>,
    outcome: WitChildTurnOutcome,
}

#[derive(Clone, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[component(record)]
pub(super) struct WitChildClosedEvent {
    #[component(name = "operation-id")]
    operation_id: String,
    #[component(name = "child-session-id")]
    child_session_id: String,
    #[component(name = "child-agent-id")]
    child_agent_id: Option<String>,
    #[component(name = "target-agent")]
    target_agent: String,
    #[component(name = "cleanup-ok")]
    cleanup_ok: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[component(record)]
pub(super) struct WitPeerEdgeChangedEvent {
    #[component(name = "operation-id")]
    operation_id: String,
    #[component(name = "source-agent-id")]
    source_agent_id: String,
    #[component(name = "peer-agent-id")]
    peer_agent_id: String,
    connected: bool,
    bidirectional: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[component(record)]
pub(super) struct WitMessageReceivedEvent {
    #[component(name = "operation-id")]
    operation_id: String,
    #[component(name = "sender-agent-id")]
    sender_agent_id: Option<String>,
    relation: Option<String>,
    ordinal: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[component(variant)]
pub(super) enum WitCollaborationEvent {
    #[component(name = "child-created")]
    ChildCreated(WitChildCreatedEvent),
    #[component(name = "child-turn-settled")]
    ChildTurnSettled(WitChildTurnSettledEvent),
    #[component(name = "child-closed")]
    ChildClosed(WitChildClosedEvent),
    #[component(name = "peer-edge-changed")]
    PeerEdgeChanged(WitPeerEdgeChangedEvent),
    #[component(name = "message-received")]
    MessageReceived(WitMessageReceivedEvent),
}

impl From<CollaborationEvent> for WitCollaborationEvent {
    fn from(value: CollaborationEvent) -> Self {
        match value {
            CollaborationEvent::ChildCreated(ev) => Self::ChildCreated(WitChildCreatedEvent {
                operation_id: ev.operation_id,
                child_session_id: ev.child_session_id,
                child_agent_id: ev.child_agent_id,
                target_agent: ev.target_agent,
                mode: ev.mode,
                interaction: ev.interaction,
            }),
            CollaborationEvent::ChildTurnSettled(ev) => {
                Self::ChildTurnSettled(WitChildTurnSettledEvent {
                    operation_id: ev.operation_id,
                    child_session_id: ev.child_session_id,
                    child_agent_id: ev.child_agent_id,
                    target_agent: ev.target_agent,
                    execution_id: ev.execution_id,
                    turn_id: ev.turn_id,
                    outcome: ev.outcome.into(),
                })
            }
            CollaborationEvent::ChildClosed(ev) => Self::ChildClosed(WitChildClosedEvent {
                operation_id: ev.operation_id,
                child_session_id: ev.child_session_id,
                child_agent_id: ev.child_agent_id,
                target_agent: ev.target_agent,
                cleanup_ok: ev.cleanup_ok,
            }),
            CollaborationEvent::PeerEdgeChanged(ev) => {
                Self::PeerEdgeChanged(WitPeerEdgeChangedEvent {
                    operation_id: ev.operation_id,
                    source_agent_id: ev.source_agent_id,
                    peer_agent_id: ev.peer_agent_id,
                    connected: ev.connected,
                    bidirectional: ev.bidirectional,
                })
            }
            CollaborationEvent::MessageReceived(ev) => {
                Self::MessageReceived(WitMessageReceivedEvent {
                    operation_id: ev.operation_id,
                    sender_agent_id: ev.sender_agent_id,
                    relation: ev.relation,
                    ordinal: ev.ordinal,
                })
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[component(record)]
pub(super) struct WitCollaborationFailure {
    code: String,
    message: String,
}

pub(super) type OnCollaborationFunc =
    TypedFunc<(WitCollaborationEvent,), (Result<(), WitCollaborationFailure>,)>;

pub(super) fn discover(component: &Component, engine: &Engine) -> Result<Option<String>, Error> {
    let Some(matched) = super::find_unique_agent_interface(
        component.exports(engine).map(|(name, _)| name),
        COLLABORATION_INTERFACE_NAME,
        "export",
    )?
    else {
        return Ok(None);
    };
    let Some((_, version)) = matched.split_once('@') else {
        return Err(invalid(&matched));
    };
    if parse_semver(version).is_none_or(|ver| ver < (0, 13, 2)) {
        return Err(invalid(&matched));
    }
    let Some(export) = component.get_export(engine, &matched) else {
        return Ok(None);
    };
    let ComponentItem::ComponentInstance(interface) = export.ty else {
        return Err(invalid(&matched));
    };
    match interface
        .get_export(engine, "on-collaboration")
        .map(|item| item.ty)
    {
        Some(ComponentItem::ComponentFunc(function)) if matches_signature(&function) => {
            Ok(Some(matched))
        }
        _ => Err(invalid(&matched)),
    }
}

pub(super) fn bind(
    store: &mut Store<RuntimeState>,
    instance: &ComponentInstance,
    collaboration_interface: &str,
) -> wasmtime::Result<OnCollaborationFunc> {
    let interface = instance
        .get_export_index(&mut *store, None, collaboration_interface)
        .ok_or_else(|| {
            wasmtime::Error::msg(format!(
                "missing Agent collaboration interface {collaboration_interface}"
            ))
        })?;
    let export = instance
        .get_export_index(&mut *store, Some(&interface), "on-collaboration")
        .ok_or_else(|| {
            wasmtime::Error::msg("missing collaboration on-collaboration export")
        })?;
    instance.get_typed_func(store, export)
}

pub(super) async fn call_on_collaboration(
    func: OnCollaborationFunc,
    accessor: &Accessor<RuntimeState>,
    event: CollaborationEvent,
) -> wasmtime::Result<Result<(), WitCollaborationFailure>> {
    let wire_event: WitCollaborationEvent = event.into();
    let (result,) = func.call_concurrent(accessor, (wire_event,)).await?;
    Ok(result)
}

pub(super) fn map_guest_failure(failure: WitCollaborationFailure) -> Error {
    let tool_failure = ToolFailure::failed(failure.code, failure.message);
    match tool_failure.validate() {
        Ok(()) => Error::ToolFailure(tool_failure),
        Err(err) => err,
    }
}

fn invalid(interface: &str) -> Error {
    Error::Wasm(
        format!(
            "Agent collaboration export `{interface}` does not match `{COLLABORATION_INTERFACE}` contract"
        )
        .into(),
    )
}

fn is_option_of(ty: &Type, inner: Type) -> bool {
    matches!(ty, Type::Option(opt) if opt.ty() == inner)
}

fn matches_signature(function: &ComponentFunc) -> bool {
    if !function.async_() || function.params().len() != 1 || function.results().len() != 1 {
        return false;
    }
    let Some(("event", Type::Variant(variant))) = function.params().next() else {
        return false;
    };
    let cases: Vec<_> = variant.cases().collect();
    if cases.len() != 5 {
        return false;
    }
    if cases[0].name != "child-created"
        || !matches!(cases[0].ty, Some(Type::Record(ref r)) if matches_child_created(r))
    {
        return false;
    }
    if cases[1].name != "child-turn-settled"
        || !matches!(cases[1].ty, Some(Type::Record(ref r)) if matches_child_turn_settled(r))
    {
        return false;
    }
    if cases[2].name != "child-closed"
        || !matches!(cases[2].ty, Some(Type::Record(ref r)) if matches_child_closed(r))
    {
        return false;
    }
    if cases[3].name != "peer-edge-changed"
        || !matches!(cases[3].ty, Some(Type::Record(ref r)) if matches_peer_edge_changed(r))
    {
        return false;
    }
    if cases[4].name != "message-received"
        || !matches!(cases[4].ty, Some(Type::Record(ref r)) if matches_message_received(r))
    {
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
    let mut err_fields = failure.fields();
    matches!(
        (err_fields.next(), err_fields.next(), err_fields.next()),
        (Some(f0), Some(f1), None)
            if f0.name == "code" && f0.ty == Type::String && f1.name == "message" && f1.ty == Type::String
    )
}

fn matches_child_created(record: &wasmtime::component::types::Record) -> bool {
    let fields: Vec<_> = record.fields().collect();
    fields.len() == 6
        && fields[0].name == "operation-id"
        && fields[0].ty == Type::String
        && fields[1].name == "child-session-id"
        && fields[1].ty == Type::String
        && fields[2].name == "child-agent-id"
        && is_option_of(&fields[2].ty, Type::String)
        && fields[3].name == "target-agent"
        && fields[3].ty == Type::String
        && fields[4].name == "mode"
        && is_option_of(&fields[4].ty, Type::String)
        && fields[5].name == "interaction"
        && fields[5].ty == Type::String
}

fn matches_child_turn_settled(record: &wasmtime::component::types::Record) -> bool {
    let fields: Vec<_> = record.fields().collect();
    fields.len() == 7
        && fields[0].name == "operation-id"
        && fields[0].ty == Type::String
        && fields[1].name == "child-session-id"
        && fields[1].ty == Type::String
        && fields[2].name == "child-agent-id"
        && is_option_of(&fields[2].ty, Type::String)
        && fields[3].name == "target-agent"
        && fields[3].ty == Type::String
        && fields[4].name == "execution-id"
        && fields[4].ty == Type::U64
        && fields[5].name == "turn-id"
        && is_option_of(&fields[5].ty, Type::U64)
        && fields[6].name == "outcome"
        && matches!(
            fields[6].ty,
            Type::Enum(ref e) if e.names().eq(["completed", "cancelled", "failed"])
        )
}

fn matches_child_closed(record: &wasmtime::component::types::Record) -> bool {
    let fields: Vec<_> = record.fields().collect();
    fields.len() == 5
        && fields[0].name == "operation-id"
        && fields[0].ty == Type::String
        && fields[1].name == "child-session-id"
        && fields[1].ty == Type::String
        && fields[2].name == "child-agent-id"
        && is_option_of(&fields[2].ty, Type::String)
        && fields[3].name == "target-agent"
        && fields[3].ty == Type::String
        && fields[4].name == "cleanup-ok"
        && fields[4].ty == Type::Bool
}

fn matches_peer_edge_changed(record: &wasmtime::component::types::Record) -> bool {
    let fields: Vec<_> = record.fields().collect();
    fields.len() == 5
        && fields[0].name == "operation-id"
        && fields[0].ty == Type::String
        && fields[1].name == "source-agent-id"
        && fields[1].ty == Type::String
        && fields[2].name == "peer-agent-id"
        && fields[2].ty == Type::String
        && fields[3].name == "connected"
        && fields[3].ty == Type::Bool
        && fields[4].name == "bidirectional"
        && fields[4].ty == Type::Bool
}

fn matches_message_received(record: &wasmtime::component::types::Record) -> bool {
    let fields: Vec<_> = record.fields().collect();
    fields.len() == 4
        && fields[0].name == "operation-id"
        && fields[0].ty == Type::String
        && fields[1].name == "sender-agent-id"
        && is_option_of(&fields[1].ty, Type::String)
        && fields[2].name == "relation"
        && is_option_of(&fields[2].ty, Type::String)
        && fields[3].name == "ordinal"
        && fields[3].ty == Type::U64
}
