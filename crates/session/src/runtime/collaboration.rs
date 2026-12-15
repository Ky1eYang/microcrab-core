//! Shared Agent collaboration event DTOs (`microcrab:agent/collaboration`).

pub(crate) use microcrab_agent_types::CollaborationEventKind;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChildTurnOutcome {
    Completed,
    Cancelled,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ChildCreatedEvent {
    pub(crate) operation_id: String,
    pub(crate) child_session_id: String,
    pub(crate) child_agent_id: Option<String>,
    pub(crate) target_agent: String,
    pub(crate) mode: Option<String>,
    pub(crate) interaction: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ChildTurnSettledEvent {
    pub(crate) operation_id: String,
    pub(crate) child_session_id: String,
    pub(crate) child_agent_id: Option<String>,
    pub(crate) target_agent: String,
    pub(crate) execution_id: u64,
    pub(crate) turn_id: Option<u64>,
    pub(crate) outcome: ChildTurnOutcome,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ChildClosedEvent {
    pub(crate) operation_id: String,
    pub(crate) child_session_id: String,
    pub(crate) child_agent_id: Option<String>,
    pub(crate) target_agent: String,
    pub(crate) cleanup_ok: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PeerEdgeChangedEvent {
    pub(crate) operation_id: String,
    pub(crate) source_agent_id: String,
    pub(crate) peer_agent_id: String,
    pub(crate) connected: bool,
    pub(crate) bidirectional: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MessageReceivedEvent {
    pub(crate) operation_id: String,
    pub(crate) sender_agent_id: Option<String>,
    pub(crate) relation: Option<String>,
    pub(crate) ordinal: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CollaborationEvent {
    ChildCreated(ChildCreatedEvent),
    ChildTurnSettled(ChildTurnSettledEvent),
    ChildClosed(ChildClosedEvent),
    PeerEdgeChanged(PeerEdgeChangedEvent),
    MessageReceived(MessageReceivedEvent),
}

impl CollaborationEvent {
    pub(crate) fn kind(&self) -> CollaborationEventKind {
        match self {
            Self::ChildCreated(_) => CollaborationEventKind::ChildCreated,
            Self::ChildTurnSettled(_) => CollaborationEventKind::ChildTurnSettled,
            Self::ChildClosed(_) => CollaborationEventKind::ChildClosed,
            Self::PeerEdgeChanged(_) => CollaborationEventKind::PeerEdgeChanged,
            Self::MessageReceived(_) => CollaborationEventKind::MessageReceived,
        }
    }

    pub(crate) fn operation_id(&self) -> &str {
        match self {
            Self::ChildCreated(ev) => &ev.operation_id,
            Self::ChildTurnSettled(ev) => &ev.operation_id,
            Self::ChildClosed(ev) => &ev.operation_id,
            Self::PeerEdgeChanged(ev) => &ev.operation_id,
            Self::MessageReceived(ev) => &ev.operation_id,
        }
    }
}
