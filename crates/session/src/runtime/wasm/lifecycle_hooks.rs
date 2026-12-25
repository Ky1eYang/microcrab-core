//! Discover, bind, and invoke optional `microcrab:agent/lifecycle` exports.
use super::RuntimeState;
use crate::Error;
use crate::runtime::execution::ToolFailure;
pub(crate) use crate::runtime::lifecycle::{
    CompactDecision, CompactTrigger, EpochReason, LifecycleEvent, LifecycleEventKind,
    LifecycleOutcome, TurnOrigin, TurnSettlement,
};
use microcrab_agent_wit::{LIFECYCLE_INTERFACE, LIFECYCLE_INTERFACE_NAME};
use wasmtime::component::types::{Component, ComponentFunc, ComponentItem, Record, Type};
use wasmtime::component::{
    Accessor, ComponentType, Instance as ComponentInstance, Lift, Lower, TypedFunc,
};
use wasmtime::{Engine, Store};

const MAX_REWRITTEN_SUMMARY_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[repr(u8)]
#[component(enum)]
pub(super) enum WitCompactTrigger {
    #[component(name = "user")]
    User,
    #[component(name = "auto")]
    Auto,
    #[component(name = "self-triggered")]
    SelfTriggered,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[repr(u8)]
#[component(enum)]
pub(super) enum WitEpochReason {
    #[component(name = "compact")]
    Compact,
    #[component(name = "rollback")]
    Rollback,
    #[component(name = "environment-refresh")]
    EnvironmentRefresh,
    #[component(name = "protocol-change")]
    ProtocolChange,
    #[component(name = "initial")]
    Initial,
}

#[derive(Clone, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[component(record)]
pub(super) struct WitCompactSummaryEvent {
    trigger: WitCompactTrigger,
    summary: String,
    instructions: Option<String>,
    #[component(name = "hint-json")]
    hint_json: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[component(record)]
pub(super) struct WitEnterEpochEvent {
    #[component(name = "epoch-id")]
    epoch_id: u64,
    reason: WitEpochReason,
}

#[derive(Clone, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[component(record)]
pub(super) struct WitSessionRestoredEvent {
    #[component(name = "epoch-id")]
    epoch_id: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[component(record)]
pub(super) struct WitSessionCloseEvent {
    #[component(name = "epoch-id")]
    epoch_id: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[repr(u8)]
#[component(enum)]
pub(super) enum WitTurnOrigin {
    #[component(name = "user")]
    User,
    #[component(name = "framework")]
    Framework,
    #[component(name = "agent")]
    Agent,
    #[component(name = "external")]
    External,
}

#[derive(Clone, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[component(record)]
pub(super) struct WitTurnStartedEvent {
    #[component(name = "epoch-id")]
    epoch_id: u64,
    #[component(name = "turn-id")]
    turn_id: u64,
    origin: WitTurnOrigin,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[repr(u8)]
#[component(enum)]
pub(super) enum WitTurnSettlement {
    #[component(name = "completed")]
    Completed,
    #[component(name = "cancelled")]
    Cancelled,
    #[component(name = "failed")]
    Failed,
    #[component(name = "budget-ended")]
    BudgetEnded,
}

#[derive(Clone, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[component(record)]
pub(super) struct WitTurnEndedEvent {
    #[component(name = "epoch-id")]
    epoch_id: u64,
    #[component(name = "turn-id")]
    turn_id: u64,
    outcome: WitTurnSettlement,
}

#[derive(Clone, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[component(record)]
pub(super) struct WitModeChangedEvent {
    #[component(name = "from-mode")]
    from_mode: Option<String>,
    #[component(name = "to-mode")]
    to_mode: String,
}

#[derive(Clone, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[component(variant)]
pub(super) enum WitLifecycleEvent {
    #[component(name = "after-compact-summary")]
    AfterCompactSummary(WitCompactSummaryEvent),
    #[component(name = "before-enter-epoch")]
    BeforeEnterEpoch(WitEnterEpochEvent),
    #[component(name = "on-session-restored")]
    OnSessionRestored(WitSessionRestoredEvent),
    #[component(name = "before-session-close")]
    BeforeSessionClose(WitSessionCloseEvent),
    #[component(name = "on-turn-ended")]
    OnTurnEnded(WitTurnEndedEvent),
    #[component(name = "on-mode-changed")]
    OnModeChanged(WitModeChangedEvent),
    #[component(name = "before-turn-complete")]
    BeforeTurnComplete(WitTurnCompletionEvent),
    #[component(name = "on-turn-started")]
    OnTurnStarted(WitTurnStartedEvent),
}

#[derive(Clone, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[component(record)]
pub(super) struct WitTurnCompletionEvent {
    #[component(name = "epoch-id")]
    epoch_id: u64,
    #[component(name = "turn-id")]
    turn_id: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[component(record)]
pub(super) struct WitCompactDecision {
    summary: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[component(variant)]
pub(super) enum WitLifecycleOutcome {
    #[component(name = "ack")]
    Ack,
    #[component(name = "compact")]
    Compact(WitCompactDecision),
}

#[derive(Clone, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[component(record)]
pub(super) struct WitLifecycleFailure {
    code: String,
    message: String,
}

impl From<CompactTrigger> for WitCompactTrigger {
    fn from(value: CompactTrigger) -> Self {
        match value {
            CompactTrigger::User => Self::User,
            CompactTrigger::Auto => Self::Auto,
            CompactTrigger::SelfTriggered => Self::SelfTriggered,
        }
    }
}

impl From<EpochReason> for WitEpochReason {
    fn from(value: EpochReason) -> Self {
        match value {
            EpochReason::Compact => Self::Compact,
            EpochReason::Rollback => Self::Rollback,
            EpochReason::EnvironmentRefresh => Self::EnvironmentRefresh,
            EpochReason::ProtocolChange => Self::ProtocolChange,
            EpochReason::Initial => Self::Initial,
        }
    }
}

impl From<LifecycleEvent> for WitLifecycleEvent {
    fn from(value: LifecycleEvent) -> Self {
        match value {
            LifecycleEvent::AfterCompactSummary(ev) => {
                Self::AfterCompactSummary(WitCompactSummaryEvent {
                    trigger: ev.trigger.into(),
                    summary: ev.summary,
                    instructions: ev.instructions,
                    hint_json: ev.hint_json,
                })
            }
            LifecycleEvent::BeforeEnterEpoch(ev) => Self::BeforeEnterEpoch(WitEnterEpochEvent {
                epoch_id: ev.epoch_id,
                reason: ev.reason.into(),
            }),
            LifecycleEvent::OnSessionRestored(ev) => {
                Self::OnSessionRestored(WitSessionRestoredEvent {
                    epoch_id: ev.epoch_id,
                })
            }
            LifecycleEvent::BeforeSessionClose(ev) => {
                Self::BeforeSessionClose(WitSessionCloseEvent {
                    epoch_id: ev.epoch_id,
                })
            }
            LifecycleEvent::OnTurnStarted(ev) => Self::OnTurnStarted(WitTurnStartedEvent {
                epoch_id: ev.epoch_id,
                turn_id: ev.turn_id,
                origin: match ev.origin {
                    TurnOrigin::User => WitTurnOrigin::User,
                    TurnOrigin::Framework => WitTurnOrigin::Framework,
                    TurnOrigin::Agent => WitTurnOrigin::Agent,
                    TurnOrigin::External => WitTurnOrigin::External,
                },
            }),
            LifecycleEvent::BeforeTurnComplete(ev) => {
                Self::BeforeTurnComplete(WitTurnCompletionEvent {
                    epoch_id: ev.epoch_id,
                    turn_id: ev.turn_id,
                })
            }
            LifecycleEvent::OnTurnEnded(ev) => Self::OnTurnEnded(WitTurnEndedEvent {
                epoch_id: ev.epoch_id,
                turn_id: ev.turn_id,
                outcome: match ev.outcome {
                    TurnSettlement::Completed => WitTurnSettlement::Completed,
                    TurnSettlement::Cancelled => WitTurnSettlement::Cancelled,
                    TurnSettlement::Failed => WitTurnSettlement::Failed,
                    TurnSettlement::BudgetEnded => WitTurnSettlement::BudgetEnded,
                },
            }),
            LifecycleEvent::OnModeChanged(ev) => Self::OnModeChanged(WitModeChangedEvent {
                from_mode: ev.from_mode,
                to_mode: ev.to_mode,
            }),
        }
    }
}

impl From<WitLifecycleOutcome> for LifecycleOutcome {
    fn from(value: WitLifecycleOutcome) -> Self {
        match value {
            WitLifecycleOutcome::Ack => Self::Ack,
            WitLifecycleOutcome::Compact(decision) => Self::Compact(CompactDecision {
                summary: decision.summary,
            }),
        }
    }
}

pub(super) type OnEventFunc =
    TypedFunc<(WitLifecycleEvent,), (Result<WitLifecycleOutcome, WitLifecycleFailure>,)>;

pub(super) fn discover(component: &Component, engine: &Engine) -> Result<Option<String>, Error> {
    let Some(matched) = super::find_unique_agent_interface(
        component.exports(engine).map(|(name, _)| name),
        LIFECYCLE_INTERFACE_NAME,
        "export",
    )?
    else {
        return Ok(None);
    };
    let Some(export) = component.get_export(engine, &matched) else {
        return Ok(None);
    };
    let ComponentItem::ComponentInstance(interface) = export.ty else {
        return Err(invalid(&matched));
    };
    match interface.get_export(engine, "on-event").map(|item| item.ty) {
        Some(ComponentItem::ComponentFunc(function)) if matches_signature(&function) => {
            Ok(Some(matched))
        }
        _ => Err(invalid(&matched)),
    }
}

pub(super) fn bind(
    store: &mut Store<RuntimeState>,
    instance: &ComponentInstance,
    lifecycle_interface: &str,
) -> wasmtime::Result<OnEventFunc> {
    let interface = instance
        .get_export_index(&mut *store, None, lifecycle_interface)
        .ok_or_else(|| {
            wasmtime::Error::msg(format!(
                "missing Agent lifecycle interface {lifecycle_interface}"
            ))
        })?;
    let export = instance
        .get_export_index(&mut *store, Some(&interface), "on-event")
        .ok_or_else(|| wasmtime::Error::msg("missing lifecycle on-event export"))?;
    instance.get_typed_func(store, export)
}

pub(super) async fn call_on_event(
    func: OnEventFunc,
    accessor: &Accessor<RuntimeState>,
    event: LifecycleEvent,
) -> wasmtime::Result<Result<LifecycleOutcome, WitLifecycleFailure>> {
    let wire_event: WitLifecycleEvent = event.into();
    let (result,) = func.call_concurrent(accessor, (wire_event,)).await?;
    Ok(result.map(Into::into))
}

pub(crate) fn validate_outcome(
    kind: LifecycleEventKind,
    outcome: LifecycleOutcome,
) -> Result<LifecycleOutcome, Error> {
    match (kind, &outcome) {
        (LifecycleEventKind::AfterCompactSummary, LifecycleOutcome::Ack) => Ok(outcome),
        (LifecycleEventKind::AfterCompactSummary, LifecycleOutcome::Compact(decision)) => {
            if let Some(summary) = &decision.summary {
                if summary.trim().is_empty() {
                    return Err(Error::protocol(
                        "after-compact-summary returned an empty rewritten summary",
                    ));
                }
                if summary.len() > MAX_REWRITTEN_SUMMARY_BYTES {
                    return Err(Error::Protocol(
                        format!(
                            "after-compact-summary rewritten summary exceeds {MAX_REWRITTEN_SUMMARY_BYTES} bytes"
                        )
                        .into(),
                    ));
                }
            }
            Ok(outcome)
        }
        (_, LifecycleOutcome::Ack) => Ok(outcome),
        (_, LifecycleOutcome::Compact(_)) => Err(Error::Protocol(
            format!(
                "lifecycle event {:?} returned invalid compact decision outcome",
                kind
            )
            .into(),
        )),
    }
}

pub(super) fn map_guest_failure(failure: WitLifecycleFailure) -> Result<LifecycleOutcome, Error> {
    let tool_failure = ToolFailure::failed(failure.code, failure.message);
    tool_failure.validate()?;
    Err(Error::ToolFailure(tool_failure))
}

fn invalid(interface: &str) -> Error {
    Error::Wasm(
        format!(
            "Agent lifecycle export `{interface}` does not match `{LIFECYCLE_INTERFACE}` contract"
        )
        .into(),
    )
}

fn matches_signature(function: &ComponentFunc) -> bool {
    if !function.async_() || function.params().len() != 1 || function.results().len() != 1 {
        return false;
    }
    let Some(("event", Type::Variant(_))) = function.params().next() else {
        return false;
    };
    let Some(Type::Result(result)) = function.results().next() else {
        return false;
    };
    let Some(Type::Variant(_)) = result.ok() else {
        return false;
    };
    let Some(Type::Record(failure)) = result.err() else {
        return false;
    };
    fields(
        &failure,
        &[("code", Type::String), ("message", Type::String)],
    )
}

fn fields(record: &Record, expected: &[(&str, Type)]) -> bool {
    record
        .fields()
        .map(|field| (field.name, field.ty))
        .eq(expected.iter().cloned())
}
