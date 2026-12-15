//! Shared Agent lifecycle event and outcome DTOs (`microcrab:agent/lifecycle`).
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TurnOrigin {
    User,
    Framework,
    Agent,
    External,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TurnStartedEvent {
    pub(crate) epoch_id: u64,
    pub(crate) turn_id: u64,
    pub(crate) origin: TurnOrigin,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TurnCompletionEvent {
    pub(crate) epoch_id: u64,
    pub(crate) turn_id: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StagedWakeIntent {
    pub(crate) session_id: String,
    pub(crate) binding_identity: String,
    pub(crate) agent_id: String,
    pub(crate) epoch_id: u64,
    pub(crate) turn_id: u64,
    pub(crate) prompt: String,
    pub(crate) reason: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TurnSettlement {
    Completed,
    Cancelled,
    Failed,
    BudgetEnded,
}

impl TurnSettlement {
    pub(crate) fn settled(
        result: Result<super::TurnStopReason, &crate::Error>,
        has_continuation: bool,
    ) -> Option<Self> {
        use super::TurnStopReason;
        if has_continuation {
            return None;
        }
        Some(match result {
            Ok(TurnStopReason::ModelCompleted) => Self::Completed,
            Ok(TurnStopReason::RoundLimit) => Self::BudgetEnded,
            Err(crate::Error::Cancelled) => Self::Cancelled,
            Ok(TurnStopReason::RepeatedInvalidToolArguments) | Err(_) => Self::Failed,
        })
    }
}

#[cfg(test)]
#[test]
fn turn_settlement_distinguishes_stops_from_retryable_requests() {
    use super::TurnStopReason;
    use crate::Error;
    for (result, expected) in [
        (Ok(TurnStopReason::ModelCompleted), TurnSettlement::Completed),
        (Ok(TurnStopReason::RoundLimit), TurnSettlement::BudgetEnded),
        (Ok(TurnStopReason::RepeatedInvalidToolArguments), TurnSettlement::Failed),
        (Err(&Error::Cancelled), TurnSettlement::Cancelled),
        (Err(&Error::Transport), TurnSettlement::Failed),
    ] {
        assert_eq!(TurnSettlement::settled(result, true), None);
        assert_eq!(TurnSettlement::settled(result, false), Some(expected));
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TurnEndedEvent {
    pub(crate) epoch_id: u64,
    pub(crate) turn_id: u64,
    pub(crate) outcome: TurnSettlement,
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
    BeforeTurnComplete(TurnCompletionEvent),
    OnTurnStarted(TurnStartedEvent),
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
            Self::BeforeTurnComplete(_) => LifecycleEventKind::BeforeTurnComplete,
            Self::OnTurnStarted(_) => LifecycleEventKind::OnTurnStarted,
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
