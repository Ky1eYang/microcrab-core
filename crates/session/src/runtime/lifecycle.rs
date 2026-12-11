//! Shared Agent lifecycle event and outcome DTOs (`microcrab:agent/lifecycle@0.11.2`).
pub(crate) use microcrab_agent_types::{CompactTrigger, EpochReason, LifecycleEventKind};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CompactSummaryEvent {
    pub(crate) trigger: CompactTrigger,
    pub(crate) summary: String,
    pub(crate) instructions: Option<String>,
    pub(crate) hint_json: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EnterEpochEvent {
    pub(crate) epoch_id: u64,
    pub(crate) reason: EpochReason,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SessionRestoredEvent {
    pub(crate) epoch_id: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SessionCloseEvent {
    pub(crate) epoch_id: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TurnEndedEvent {
    pub(crate) epoch_id: u64,
    pub(crate) turn_id: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ModeChangedEvent {
    pub(crate) from_mode: Option<String>,
    pub(crate) to_mode: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LifecycleEvent {
    AfterCompactSummary(CompactSummaryEvent),
    BeforeEnterEpoch(EnterEpochEvent),
    OnSessionRestored(SessionRestoredEvent),
    BeforeSessionClose(SessionCloseEvent),
    OnTurnEnded(TurnEndedEvent),
    OnModeChanged(ModeChangedEvent),
}

impl LifecycleEvent {
    pub(crate) fn kind(&self) -> LifecycleEventKind {
        match self {
            Self::AfterCompactSummary(_) => LifecycleEventKind::AfterCompactSummary,
            Self::BeforeEnterEpoch(_) => LifecycleEventKind::BeforeEnterEpoch,
            Self::OnSessionRestored(_) => LifecycleEventKind::OnSessionRestored,
            Self::BeforeSessionClose(_) => LifecycleEventKind::BeforeSessionClose,
            Self::OnTurnEnded(_) => LifecycleEventKind::OnTurnEnded,
            Self::OnModeChanged(_) => LifecycleEventKind::OnModeChanged,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CompactDecision {
    pub(crate) summary: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LifecycleOutcome {
    Ack,
    Compact(CompactDecision),
}
