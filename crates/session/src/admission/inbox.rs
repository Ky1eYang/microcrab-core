//! In-memory insertion owner. Claim snapshots never remove entries;
//! only the Context append owner acknowledges them after a successful transaction.
use crate::runtime::execution::{ExecutionId, ExecutionStatus, ToolFailure};
use crate::{Error, InputAdmissionResolver, SessionInput};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::hash::BuildHasher;
use std::sync::{Arc, Mutex};

pub(crate) const MAX_IDLE_CARRIERS: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EnqueueWakeOutcome {
    Enqueued,
    Preempted,
    Duplicate,
}

/// Read-only user insertion facts from the shared inbox, excluding framework notices.
#[derive(Clone, Debug, Serialize)]
pub struct InboxSnapshot {
    pub inbox_id: String,
    pub items: Vec<PendingInput>,
    pub active: bool,
    /// Runtime-only foreground execution timing, not queue admission time.
    #[serde(skip)]
    pub execution_started_at_ms: Option<u64>,
    #[serde(skip)]
    pub execution_ended_at_ms: Option<u64>,
    pub paused: bool,
    /// Encoded user input bytes retained in the Inbox.
    pub used_bytes: usize,
}
#[derive(Clone, Debug, Serialize)]
pub struct PendingInput {
    pub id: u64,
    pub revision: u64,
    pub claimed: bool,
    pub mode: PendingInputMode,
    pub input: SessionInput,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub submission_operation_id: Option<String>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PendingInputMode {
    Queue,
    Steer,
}

/// Typed CAS/admission failures. Details never contain input or private bodies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PendingInputError {
    #[error("Session inbox incarnation changed")]
    InboxChanged,
    #[error("Pending input no longer exists")]
    NotFound,
    #[error("Pending input revision changed")]
    RevisionConflict,
    #[error("Pending input is claimed for admission")]
    Claimed,
    #[error("Only the oldest pending user input can be resumed")]
    NotFirst,
    #[error("Resume or retry the retained continuation before pending input")]
    Continuation,
}

const NOTICE_ITEMS: usize = 128;
const NOTICE_BYTES: usize = 128 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lane {
    NextTurn,
    NextStep,
    Observe,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StateDelivery {
    Wake,
    Continue,
    Passive,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NoticeKind {
    Terminal,
    Lifecycle,
    Metadata,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NoticeKey {
    Execution {
        session_id: String,
        execution_id: ExecutionId,
        change: NoticeKind,
    },
}
/// Facts deliberately exclude output and interaction bodies. Producers are wired
/// only after the execution/delivery architecture audit, not by observing rows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NoticeFact {
    pub status: ExecutionStatus,
    pub failure: Option<ToolFailure>,
    pub exit_code: Option<i32>,
}
#[derive(Clone, Debug, Serialize)]
pub struct StateNotice {
    pub delivery: StateDelivery,
    pub key: NoticeKey,
    pub fact: NoticeFact,
}
#[derive(Clone)]
pub(crate) struct UserEntry {
    pub id: u64,
    pub revision: u64,
    pub claimed: bool,
    pub lane: Lane,
    pub input: SessionInput,
    pub source: Option<microcrab_generate_transport::UserSource>,
    pub submission_operation_id: Option<String>,
    pub admission_resolver: Option<Arc<dyn InputAdmissionResolver>>,
    bytes: usize,
}
#[derive(Clone)]
pub(crate) struct NoticeEntry {
    pub id: u64,
    pub ordinal: u64,
    pub lane: Lane,
    pub notice: StateNotice,
    bytes: usize,
}
fn is_tag_safe_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.bytes().enumerate().all(|(index, byte)| {
            byte == b'_'
                || byte.is_ascii_alphabetic()
                || (index > 0 && (byte.is_ascii_digit() || byte == b'-'))
        })
}

fn validate_submission_source(source: Option<&microcrab_generate_transport::UserSource>) -> Result<(), Error> {
    if let Some(microcrab_generate_transport::UserSource::External { identity }) = source
        && !is_tag_safe_token(identity)
    {
        return Err(Error::config(
            "sourced external identity must be a 1..64 byte tag-safe token",
        ));
    }
    Ok(())
}

fn retained_user_bytes(retained: usize, incoming: usize) -> Result<usize, Error> {
    retained.checked_add(incoming).ok_or_else(|| {
        crate::budget::reject(crate::LimitKind::Arithmetic, "Inbox encoded byte count overflow")
    })
}

fn execution_now_ms() -> Option<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
}

#[cfg(test)]
mod timing_tests {
    use super::*;

    #[test]
    fn user_inbox_retains_large_entries_and_preserves_ordinals() {
        let mut inbox = InboxState::default();
        for _ in 0..128 {
            inbox.enqueue("pending".into(), false).unwrap();
        }
        let large = SessionInput::text("x".repeat(1024 * 1024 + 1));
        inbox
            .enqueue_submission(large.clone(), false, Some("large".into()), None)
            .unwrap();
        let before = inbox.snapshot();
        assert_eq!(before.items.len(), 129);
        assert!(before.used_bytes > 1024 * 1024);
        let last = &before.items[128];
        assert_eq!(last.id, 129);
        assert_eq!(last.input, large);
        assert_eq!(last.submission_operation_id.as_deref(), Some("large"));
        let first = &before.items[0];
        inbox.remove("", first.id, first.revision).unwrap();
        inbox.enqueue("replacement".into(), false).unwrap();
        assert_eq!(inbox.snapshot().items.last().unwrap().id, 130);
    }

    #[test]
    fn submission_identity_survives_edit_conversion_claim_and_removal() {
        let mut inbox = InboxState::default();
        inbox
            .enqueue_submission("same".into(), false, Some("first".into()), None)
            .unwrap();
        inbox
            .enqueue_submission("same".into(), false, Some("second".into()), None)
            .unwrap();
        let first = inbox.snapshot().items[0].clone();
        let changed = inbox
            .update(
                "",
                first.id,
                first.revision,
                Some("transformed".into()),
                Some(PendingInputMode::Steer),
            )
            .unwrap();
        assert_eq!(changed.submission_operation_id.as_deref(), Some("first"));
        assert_eq!(
            inbox.snapshot().items[1].submission_operation_id.as_deref(),
            Some("second")
        );
        let claim = inbox
            .claim_pending_resume("", changed.id, changed.revision)
            .unwrap();
        assert_eq!(claim.submission_operation_id.as_deref(), Some("first"));
        assert!(inbox.remove("", claim.id, claim.revision).is_err());
        inbox.release_claims(&[claim.id]);
        let removed = inbox.remove("", claim.id, claim.revision).unwrap();
        assert_eq!(removed.submission_operation_id.as_deref(), Some("first"));
        assert_eq!(
            inbox.snapshot().items[0].submission_operation_id.as_deref(),
            Some("second")
        );
    }

    #[test]
    fn execution_timing_is_owned_by_actual_foreground_transitions() {
        let mut inbox = InboxState::default();
        let initial = inbox.snapshot();
        assert!(!initial.active);
        assert!(initial.execution_started_at_ms.is_none());
        assert!(initial.execution_ended_at_ms.is_none());
        inbox.end_turn(true);
        assert!(inbox.snapshot().execution_ended_at_ms.is_none());
        inbox.begin_turn();
        assert!(inbox.snapshot().execution_started_at_ms.is_some());
        // Repeated observations/steering must not reset a running clock.
        inbox.execution_started_at_ms = Some(42);
        inbox.begin_turn();
        assert_eq!(inbox.snapshot().execution_started_at_ms, Some(42));
        inbox.end_turn(true);
        let stopped = inbox.snapshot();
        assert!(!stopped.active);
        assert!(stopped.paused);
        assert!(stopped.execution_ended_at_ms.is_some());
        inbox.end_turn(false);
        assert_eq!(
            inbox.snapshot().execution_ended_at_ms,
            stopped.execution_ended_at_ms
        );
        inbox.begin_turn();
        assert!(inbox.snapshot().execution_ended_at_ms.is_none());
        assert_ne!(inbox.snapshot().execution_started_at_ms, Some(42));
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AgentWakeEntry {
    pub id: u64,
    pub operation_id: String,
    pub agent_id: String,
    pub source_agent_id: String,
    pub binding_identity: String,
    pub origin_epoch_id: u64,
    pub origin_turn_id: u64,
    pub prompt: String,
    pub claimed: bool,
    pub span_anchor: Option<crate::observation::lifecycle::WakeSpanAnchor>,
}

#[derive(Default)]
pub(crate) struct InboxState {
    inbox_id: String,
    pub active: bool,
    execution_started_at_ms: Option<u64>,
    execution_ended_at_ms: Option<u64>,
    pub paused: bool,
    pub model_admission_paused: bool,
    pub retired: bool,
    pub retiring: bool,
    next_id: u64,
    carriers: std::collections::BTreeMap<u64, crate::state::communication::inbox::AcceptedCarrier>,
    carrier_ops: std::collections::HashMap<String, u64>,
    communication_enabled: bool,
    users: VecDeque<UserEntry>,
    notices: Vec<NoticeEntry>,
    agent_wake: Option<AgentWakeEntry>,
    user_bytes: usize,
    notice_bytes: usize,
}
pub(crate) struct Inbox {
    pub state: Mutex<InboxState>,
    pub changed: tokio::sync::Notify,
    // Separate from the dispatcher: observers must not consume its wake permit.
    pub steering_changed: tokio::sync::Notify,
    pub notices_changed: tokio::sync::broadcast::Sender<StateNotice>,
}
impl Inbox {
    /// Observe retained unclaimed steering input, including arrivals before the
    /// observer starts. Register before inspecting state to avoid a lost wake.
    pub async fn wait_for_steer(&self) {
        loop {
            let changed = self.steering_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            {
                let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
                if state.active
                    && state
                        .users
                        .iter()
                        .any(|entry| entry.lane == Lane::NextStep && !entry.claimed)
                {
                    return;
                }
            }
            changed.await;
        }
    }
}
impl Default for Inbox {
    fn default() -> Self {
        Self {
            state: Mutex::new(InboxState {
                inbox_id: format!(
                    "{:016x}{:016x}",
                    std::collections::hash_map::RandomState::new().hash_one("inbox-instance-a"),
                    std::collections::hash_map::RandomState::new().hash_one("inbox-instance-b")
                ),
                ..Default::default()
            }),
            steering_changed: tokio::sync::Notify::new(),
            changed: tokio::sync::Notify::new(),
            notices_changed: tokio::sync::broadcast::channel(128).0,
        }
    }
}
#[derive(Clone)]
pub(crate) enum TurnEntry {
    User(UserEntry),
    Framework(NoticeEntry),
    Carriers(Vec<IdleCarrier>),
    AgentWake(AgentWakeEntry),
}
#[derive(Clone)]
pub(crate) enum IdleCarrier {
    Framework(NoticeEntry),
    Accepted(crate::state::communication::inbox::AcceptedCarrier),
}
impl IdleCarrier {
    pub fn id(&self) -> u64 {
        match self {
            Self::Framework(entry) => entry.ordinal,
            Self::Accepted(entry) => entry.ordinal,
        }
    }
    pub fn input(&self) -> Result<(SessionInput, microcrab_generate_transport::UserSource), Error> {
        match self {
            Self::Framework(entry) => Ok((
                TurnEntry::Framework(entry.clone()).input()?,
                microcrab_generate_transport::UserSource::Framework,
            )),
            Self::Accepted(entry) => {
                Ok((SessionInput::text(entry.body.clone()), entry.source.clone()))
            }
        }
    }
}
impl TurnEntry {
    pub fn input(&self) -> Result<SessionInput, Error> {
        match self {
            Self::User(entry) => Ok(entry.input.clone()),
            Self::AgentWake(entry) => Ok(SessionInput::text(entry.prompt.clone())),
            Self::Carriers(entries) => entries
                .first()
                .ok_or_else(|| Error::config("empty carrier run"))
                .and_then(|entry| entry.input().map(|(input, _)| input)),
            Self::Framework(entry) => Ok(SessionInput::text(format!(
                "Framework execution notice. Inspect output with job when needed.\n{}",
                serde_json::to_string(&(&entry.notice.key, &entry.notice.fact))?
            ))),
        }
    }
    pub fn id(&self) -> u64 {
        match self {
            Self::User(entry) => entry.id,
            Self::Carriers(entries) => entries[0].id(),
            Self::Framework(entry) => entry.id,
            Self::AgentWake(entry) => entry.id,
        }
    }
    pub fn framework(&self) -> bool {
        matches!(self, Self::Framework(_) | Self::Carriers(_))
    }
}
#[derive(Default)]
pub(crate) struct StepSnapshot {
    pub users: Vec<UserEntry>,
    pub notices: Vec<NoticeEntry>,
}
impl InboxState {
    pub fn snapshot(&self) -> InboxSnapshot {
        InboxSnapshot {
            inbox_id: self.inbox_id.clone(),
            items: self
                .users
                .iter()
                .map(|entry| PendingInput {
                    id: entry.id,
                    revision: entry.revision,
                    claimed: entry.claimed,
                    mode: if entry.lane == Lane::NextStep {
                        PendingInputMode::Steer
                    } else {
                        PendingInputMode::Queue
                    },
                    input: entry.input.clone(),
                    submission_operation_id: entry.submission_operation_id.clone(),
                })
                .collect(),
            active: self.active,
            execution_started_at_ms: self.execution_started_at_ms,
            execution_ended_at_ms: self.execution_ended_at_ms,
            paused: self.is_paused(),
            used_bytes: self.user_bytes,
        }
    }
    pub(crate) fn id(&mut self) -> Result<u64, Error> {
        self.next_id = self.next_id.checked_add(1).ok_or_else(|| {
            crate::budget::reject(crate::LimitKind::Arithmetic, "inbox ordinal overflow")
        })?;
        Ok(self.next_id)
    }
    #[cfg(test)]
    pub fn enqueue(&mut self, input: SessionInput, steer: bool) -> Result<(), Error> {
        self.enqueue_submission(input, steer, None, None)
    }
    pub fn claimed_user(&self, id: u64) -> Option<&UserEntry> {
        self.users
            .iter()
            .find(|entry| entry.id == id && entry.claimed)
    }
    #[cfg(test)]
    pub fn enqueue_submission(
        &mut self,
        input: SessionInput,
        steer: bool,
        submission_operation_id: Option<String>,
        admission_resolver: Option<Arc<dyn InputAdmissionResolver>>,
    ) -> Result<(), Error> {
        self.enqueue_submission_with_source_preempting(
            input,
            steer,
            submission_operation_id,
            admission_resolver,
            None,
        )?;
        Ok(())
    }
    pub(crate) fn enqueue_submission_with_source_preempting(
        &mut self,
        input: SessionInput,
        steer: bool,
        submission_operation_id: Option<String>,
        admission_resolver: Option<Arc<dyn InputAdmissionResolver>>,
        source: Option<microcrab_generate_transport::UserSource>,
    ) -> Result<Option<AgentWakeEntry>, Error> {
        if self.retired || self.retiring {
            return Err(Error::config("Session conversation is retired or retiring"));
        }
        validate_submission_source(source.as_ref())?;
        crate::admission::variables::validate_change(&input.variables)?;
        let bytes = super::measurement::serialized_size(&input, None)?;
        let used_bytes = retained_user_bytes(self.user_bytes, bytes)?;
        let id = self.id()?;
        let clear_wake = source.is_none();
        self.users.push_back(UserEntry {
            id,
            revision: 0,
            claimed: false,
            lane: if steer && self.active {
                Lane::NextStep
            } else {
                Lane::NextTurn
            },
            input,
            source,
            submission_operation_id,
            admission_resolver,
            bytes,
        });
        let cleared_wake = if clear_wake {
            self.clear_unclaimed_agent_wake()
        } else {
            None
        };
        self.user_bytes = used_bytes;
        Ok(cleared_wake)
    }
    pub(crate) fn has_preempting_work(&self) -> bool {
        self.retired
            || self.retiring
            || self.is_paused()
            || !self.users.is_empty()
            || !self.carriers.is_empty()
    }
    pub(crate) fn enqueue_agent_wake(
        &mut self,
        mut entry: AgentWakeEntry,
    ) -> Result<EnqueueWakeOutcome, Error> {
        if self.has_preempting_work() {
            return Ok(EnqueueWakeOutcome::Preempted);
        }
        if self
            .agent_wake
            .as_ref()
            .is_some_and(|existing| existing.operation_id == entry.operation_id)
        {
            return Ok(EnqueueWakeOutcome::Duplicate);
        }
        entry.id = self.id()?;
        entry.claimed = false;
        self.agent_wake = Some(entry);
        Ok(EnqueueWakeOutcome::Enqueued)
    }
    pub(crate) fn acknowledge_agent_wake(&mut self, operation_id: &str) -> Option<AgentWakeEntry> {
        if self
            .agent_wake
            .as_ref()
            .is_some_and(|entry| entry.operation_id == operation_id)
        {
            self.agent_wake.take()
        } else {
            None
        }
    }
    pub(crate) fn clear_agent_wake_if(&mut self, operation_id: &str) -> Option<AgentWakeEntry> {
        if self
            .agent_wake
            .as_ref()
            .is_some_and(|entry| entry.operation_id == operation_id)
        {
            self.agent_wake.take()
        } else {
            None
        }
    }
    pub(crate) fn clear_unclaimed_agent_wake(&mut self) -> Option<AgentWakeEntry> {
        if self
            .agent_wake
            .as_ref()
            .is_some_and(|entry| !entry.claimed)
        {
            self.agent_wake.take()
        } else {
            None
        }
    }
    fn pending_index(&self, inbox_id: &str, id: u64, revision: u64) -> Result<usize, Error> {
        if self.inbox_id != inbox_id {
            return Err(PendingInputError::InboxChanged.into());
        }
        let index = self
            .users
            .iter()
            .position(|entry| entry.id == id)
            .ok_or(PendingInputError::NotFound)?;
        let entry = &self.users[index];
        if entry.claimed {
            return Err(PendingInputError::Claimed.into());
        }
        if entry.revision != revision {
            return Err(PendingInputError::RevisionConflict.into());
        }
        if self.retired || self.retiring {
            return Err(Error::Closed);
        }
        Ok(index)
    }
    /// Every successful write intent increments revision, including no-ops.
    /// Validate the replacement before publishing it.
    pub fn update(
        &mut self,
        inbox_id: &str,
        id: u64,
        revision: u64,
        input: Option<SessionInput>,
        mode: Option<PendingInputMode>,
    ) -> Result<PendingInput, Error> {
        let index = self.pending_index(inbox_id, id, revision)?;
        if input.is_none() && mode.is_none() {
            return Err(Error::config("empty inbox update"));
        }
        let old = &self.users[index];
        let next_revision = old.revision.checked_add(1).ok_or_else(|| {
            crate::budget::reject(crate::LimitKind::Arithmetic, "inbox revision overflow")
        })?;
        let input = input.unwrap_or_else(|| old.input.clone());
        super::variables::validate_change(&input.variables)?;
        let bytes = super::measurement::serialized_size(&input, None)?;
        let used_bytes = retained_user_bytes(self.user_bytes - old.bytes, bytes)?;
        let lane = match mode {
            Some(PendingInputMode::Steer) if self.active => Lane::NextStep,
            Some(_) => Lane::NextTurn,
            None => old.lane,
        };
        let submission_operation_id = old.submission_operation_id.clone();
        self.users[index] = UserEntry {
            id,
            revision: next_revision,
            claimed: false,
            lane,
            input: input.clone(),
            source: old.source.clone(),
            submission_operation_id: submission_operation_id.clone(),
            admission_resolver: old.admission_resolver.clone(),
            bytes,
        };
        self.user_bytes = used_bytes;
        Ok(PendingInput {
            id,
            revision: next_revision,
            claimed: false,
            input,
            submission_operation_id,
            mode: if lane == Lane::NextStep {
                PendingInputMode::Steer
            } else {
                PendingInputMode::Queue
            },
        })
    }
    pub fn remove(
        &mut self,
        inbox_id: &str,
        id: u64,
        revision: u64,
    ) -> Result<PendingInput, Error> {
        let index = self.pending_index(inbox_id, id, revision)?;
        let entry = self
            .users
            .remove(index)
            .expect("validated pending input index");
        self.user_bytes -= entry.bytes;
        Ok(PendingInput {
            id: entry.id,
            revision: entry.revision,
            claimed: false,
            mode: if entry.lane == Lane::NextStep {
                PendingInputMode::Steer
            } else {
                PendingInputMode::Queue
            },
            input: entry.input,
            submission_operation_id: entry.submission_operation_id,
        })
    }
    /// Explicit user admission resumes only the witnessed FIFO head. Failed CAS
    /// leaves both retention and deliberate pause unchanged.
    pub fn claim_pending_resume(
        &mut self,
        inbox_id: &str,
        id: u64,
        revision: u64,
    ) -> Result<UserEntry, Error> {
        let index = self.pending_index(inbox_id, id, revision)?;
        if index != 0 {
            return Err(PendingInputError::NotFirst.into());
        }
        if self.active {
            return Err(Error::Busy);
        }
        self.users[index].claimed = true;
        Ok(self.users[index].clone())
    }
    pub fn release_claims(&mut self, ids: &[u64]) {
        for entry in &mut self.users {
            if ids.contains(&entry.id) {
                entry.claimed = false;
            }
        }
    }
    pub fn post(&mut self, mut notice: StateNotice) -> Result<(), Error> {
        let key_valid = match &notice.key {
            NoticeKey::Execution { session_id, .. } => {
                !session_id.is_empty() && session_id.len() <= 256
            }
        };
        if !key_valid {
            return Err(Error::config("invalid framework notice key"));
        }
        if let Some(failure) = &notice.fact.failure {
            failure.validate()?;
        }
        let bytes = super::Admission::serialized(
            super::AdmissionSource::StateDelivery,
            crate::LimitKind::StateDeliveryBytes,
            &(&notice.key, &notice.fact),
            NOTICE_BYTES,
        )?
        .measurement
        .retained_bytes
        .expect("StateDelivery serialization measures retained storage");
        let old = self
            .notices
            .iter()
            .position(|entry| entry.notice.key == notice.key);
        let previous = old.map(|index| self.notices[index].bytes).unwrap_or(0);
        crate::budget::check(
            crate::LimitKind::InboxEntries,
            self.notices
                .len()
                .saturating_add(usize::from(old.is_none())),
            NOTICE_ITEMS,
        )?;
        super::Admission::check(
            super::AdmissionSource::StateDelivery,
            crate::LimitKind::StateDeliveryBytes,
            bytes,
            NOTICE_BYTES.saturating_sub(self.notice_bytes - previous),
        )?;
        let id = self.id()?;
        let ordinal = old.map(|index| self.notices[index].ordinal).unwrap_or(id);
        // Idle Wake is NextTurn. During a live turn it shares the settled
        // Continue boundary, never a user message inside a pending tool batch.
        let mut lane = match (self.active, notice.delivery) {
            (true, StateDelivery::Wake | StateDelivery::Continue) => Lane::NextStep,
            (false, StateDelivery::Wake) => Lane::NextTurn,
            _ => Lane::Observe,
        };
        if let Some(index) = old {
            let previous = &self.notices[index];
            let strength = |delivery| match delivery {
                StateDelivery::Passive => 0,
                StateDelivery::Continue => 1,
                StateDelivery::Wake => 2,
            };
            // Coalescing replaces the fact and acknowledgement identity, not an
            // outstanding admission request. Observe entries have already been
            // downgraded (or arrived idle); never revive their old delivery.
            if previous.lane != Lane::Observe
                && strength(previous.notice.delivery) > strength(notice.delivery)
            {
                notice.delivery = previous.notice.delivery;
                lane = previous.lane;
            }
        }
        let entry = NoticeEntry {
            id,
            ordinal,
            lane,
            notice,
            bytes,
        };
        if let Some(index) = old {
            self.notices[index] = entry;
        } else {
            self.notices.push(entry);
        }
        self.notice_bytes = self.notice_bytes - previous + bytes;
        Ok(())
    }
    pub fn step(&mut self, allow_framework: bool, sending: bool) -> StepSnapshot {
        let sending = sending
            || self.users.iter().any(|entry| entry.lane == Lane::NextStep)
            || (allow_framework
                && self
                    .notices
                    .iter()
                    .any(|entry| entry.lane == Lane::NextStep));
        StepSnapshot {
            users: self
                .users
                .iter_mut()
                .filter(|entry| entry.lane == Lane::NextStep && !entry.claimed)
                .map(|entry| {
                    let selected = entry.clone();
                    entry.claimed = true;
                    selected
                })
                .collect(),
            notices: self
                .notices
                .iter()
                .filter(|entry| {
                    (allow_framework && entry.lane == Lane::NextStep)
                        || (sending && (entry.lane == Lane::Observe || !allow_framework))
                })
                .cloned()
                .collect(),
        }
    }
    /// Retirement transfers only unclaimed framework facts. Success means a
    /// subscribed observer accepted the bounded event; absent observers retain
    /// the facts for the next subscription rather than silently discarding them.
    pub fn handoff_notices(&mut self, sender: &tokio::sync::broadcast::Sender<StateNotice>) {
        let ids = self
            .notices
            .iter()
            .filter_map(|entry| sender.send(entry.notice.clone()).ok().map(|_| entry.id))
            .collect::<Vec<_>>();
        self.acknowledge(&[], &ids);
    }
    pub fn deliver_notice(
        &mut self,
        notice: StateNotice,
        sender: &tokio::sync::broadcast::Sender<StateNotice>,
    ) -> Result<(), Error> {
        if !self.retired {
            return self.post(notice);
        }
        if sender.send(notice.clone()).is_err() {
            self.post(notice)?;
        }
        Ok(())
    }
    pub fn pending_inputs(&self) -> Vec<SessionInput> {
        self.users.iter().map(|entry| entry.input.clone()).collect()
    }
    pub fn ready(&self) -> bool {
        !self.users.is_empty()
            || !self.carriers.is_empty()
            || self.agent_wake.is_some()
            || self.notices.iter().any(|entry| entry.lane != Lane::Observe)
    }
    pub fn is_paused(&self) -> bool {
        self.paused || self.model_admission_paused
    }
    pub fn has_next_turn(&self) -> bool {
        !self.is_paused()
            && !self.active
            && !self.retired
            && !self.retiring
            && (!self.users.is_empty()
                || !self.carriers.is_empty()
                || self.agent_wake.as_ref().is_some_and(|wake| !wake.claimed)
                || self
                    .notices
                    .iter()
                    .any(|entry| entry.lane == Lane::NextTurn))
    }
    pub fn next_turn(&mut self) -> Option<TurnEntry> {
        if !self.has_next_turn() {
            return None;
        }
        if self.communication_enabled {
            let user_id = self.users.front().map(|entry| entry.id).unwrap_or(u64::MAX);
            let mut run = self
                .carriers
                .range(..user_id)
                // A later carrier cannot outrank this ordered prefix, even
                // after interleaving framework notices.
                .take(MAX_IDLE_CARRIERS)
                .map(|(_, entry)| entry.clone())
                .map(IdleCarrier::Accepted)
                .chain(
                    self.notices
                        .iter()
                        .filter(|entry| entry.lane == Lane::NextTurn && entry.ordinal < user_id)
                        .cloned()
                        .map(IdleCarrier::Framework),
                )
                .collect::<Vec<_>>();
            run.sort_by_key(IdleCarrier::id);
            run.truncate(MAX_IDLE_CARRIERS);
            if !run.is_empty() {
                return Some(TurnEntry::Carriers(run));
            }
        }
        let user = self.users.front().filter(|entry| !entry.claimed);
        let notice = self
            .notices
            .iter()
            .filter(|entry| entry.lane == Lane::NextTurn)
            .min_by_key(|entry| entry.ordinal);
        let selected = match (user, notice) {
            (Some(user), Some(notice)) if notice.ordinal < user.id => {
                Some(TurnEntry::Framework(notice.clone()))
            }
            (Some(user), _) => Some(TurnEntry::User(user.clone())),
            (None, Some(notice)) => Some(TurnEntry::Framework(notice.clone())),
            _ => None,
        };
        if let Some(TurnEntry::User(selected)) = &selected {
            self.users
                .iter_mut()
                .find(|entry| entry.id == selected.id)
                .expect("selected pending entry")
                .claimed = true;
            return Some(TurnEntry::User(selected.clone()));
        }
        if selected.is_some() {
            return selected;
        }
        if let Some(wake) = self.agent_wake.as_mut().filter(|wake| !wake.claimed) {
            wake.claimed = true;
            return Some(TurnEntry::AgentWake(wake.clone()));
        }
        None
    }
    pub(crate) fn install_carriers(
        &mut self,
        pending: impl IntoIterator<Item = crate::state::communication::inbox::AcceptedCarrier>,
        next_ordinal: u64,
    ) {
        self.communication_enabled = true;
        self.next_id = self.next_id.max(next_ordinal);
        self.carriers.clear();
        self.carrier_ops.clear();
        for carrier in pending {
            self.carrier_ops.insert(carrier.operation_id.clone(), carrier.ordinal);
            self.carriers.insert(carrier.ordinal, carrier);
        }
    }
    pub(crate) fn push_carrier(
        &mut self,
        carrier: crate::state::communication::inbox::AcceptedCarrier,
        next_ordinal: u64,
    ) {
        self.communication_enabled = true;
        self.next_id = self.next_id.max(next_ordinal);
        self.carrier_ops.insert(carrier.operation_id.clone(), carrier.ordinal);
        self.carriers.insert(carrier.ordinal, carrier);
    }
    pub(crate) fn remove_carriers(
        &mut self,
        accepted: &std::collections::HashSet<&str>,
        next_ordinal: u64,
    ) {
        self.communication_enabled = true;
        self.next_id = self.next_id.max(next_ordinal);
        for op_id in accepted {
            if let Some(ordinal) = self.carrier_ops.remove(*op_id) {
                self.carriers.remove(&ordinal);
            }
        }
    }
    pub fn acknowledge(&mut self, users: &[u64], notices: &[u64]) {
        self.users.retain(|entry| {
            let keep = !users.contains(&entry.id);
            if !keep {
                self.user_bytes -= entry.bytes;
            }
            keep
        });
        self.notices.retain(|entry| {
            let keep = !notices.contains(&entry.id);
            if !keep {
                self.notice_bytes -= entry.bytes;
            }
            keep
        });
    }
    pub fn activate_notices(&mut self) {
        for entry in &mut self.notices {
            if entry.lane == Lane::NextTurn {
                entry.lane = Lane::NextStep;
            }
        }
    }
    pub fn begin_turn(&mut self) {
        if !self.active {
            self.execution_started_at_ms = execution_now_ms();
            self.execution_ended_at_ms = None;
        }
        self.active = true;
    }
    pub fn end_turn(&mut self, pause: bool) -> Option<AgentWakeEntry> {
        if self.active {
            self.execution_ended_at_ms = execution_now_ms();
        }
        self.active = false;
        self.paused |= pause;
        let cleared_wake = if pause { self.agent_wake.take() } else { None };
        for entry in &mut self.users {
            if entry.lane != Lane::NextTurn {
                entry.lane = Lane::NextTurn;
                // At the ordinal ceiling subsequent CAS writes reject overflow.
                entry.revision = entry.revision.saturating_add(1);
            }
        }
        for entry in &mut self.notices {
            if entry.lane == Lane::NextStep {
                entry.lane = if entry.notice.delivery == StateDelivery::Wake {
                    Lane::NextTurn
                } else {
                    Lane::Observe
                };
            }
        }
        cleared_wake
    }
    pub fn downgrade_framework(&mut self) {
        for entry in &mut self.notices {
            entry.lane = Lane::Observe;
        }
    }
}

#[cfg(test)]
mod carrier_order_tests {
    use super::*;
    fn carrier(id: u64) -> crate::state::communication::inbox::AcceptedCarrier {
        crate::state::communication::inbox::AcceptedCarrier {
            operation_id: format!("operation{id}"),
            ordinal: id,
            body: format!("body{id}"),
            source: microcrab_generate_transport::UserSource::External {
                identity: "speaker".into(),
            },
            correspondent: None,
            speaker: Some(crate::state::communication::ExternalSpeaker {
                identity: "speaker".into(),
            }),
        }
    }
    fn notice() -> StateNotice {
        StateNotice {
            delivery: StateDelivery::Wake,
            key: NoticeKey::Execution {
                session_id: "session".into(),
                execution_id: ExecutionId(1),
                change: NoticeKind::Metadata,
            },
            fact: NoticeFact {
                status: ExecutionStatus::Running,
                failure: None,
                exit_code: None,
            },
        }
    }
    #[test]
    fn repeated_carriers_and_coalesced_wake_keep_actual_first_ordinal_before_user() {
        let mut inbox = InboxState::default();
        inbox.install_carriers(vec![], 0);
        inbox.post(notice()).unwrap();
        let ordinal = inbox.id().unwrap();
        inbox.install_carriers(vec![carrier(ordinal)], ordinal);
        inbox.post(notice()).unwrap();
        inbox.enqueue("direct user".into(), false).unwrap();
        let late = inbox.id().unwrap();
        inbox.install_carriers(vec![carrier(ordinal), carrier(late)], late);
        let TurnEntry::Carriers(run) = inbox.next_turn().unwrap() else {
            panic!("leading carrier run")
        };
        assert_eq!(
            run.iter().map(IdleCarrier::id).collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert!(matches!(&run[0], IdleCarrier::Framework(_)));
        let ack = run
            .iter()
            .filter_map(|entry| match entry {
                IdleCarrier::Framework(entry) => Some(entry.id),
                _ => None,
            })
            .collect::<Vec<_>>();
        inbox.acknowledge(&[], &ack);
        inbox.install_carriers(vec![carrier(late)], late);
        assert!(matches!(inbox.next_turn().unwrap(), TurnEntry::User(_)));
    }
    #[test]
    fn busy_and_continue_or_observe_never_enter_idle_carrier_run() {
        let mut inbox = InboxState::default();
        inbox.install_carriers(vec![carrier(1)], 1);
        inbox.begin_turn();
        let mut continuing = notice();
        continuing.delivery = StateDelivery::Continue;
        inbox.post(continuing).unwrap();
        assert!(inbox.next_turn().is_none());
        assert_eq!(inbox.step(true, false).notices.len(), 1);
        inbox.end_turn(false);
        let TurnEntry::Carriers(run) = inbox.next_turn().unwrap() else {
            panic!("agent/external alone")
        };
        assert_eq!(run.len(), 1);
        assert!(matches!(&run[0], IdleCarrier::Accepted(_)));
        inbox.paused = true;
        assert!(inbox.next_turn().is_none());
    }

    #[test]
    fn agent_wake_yields_to_user_preempts_on_enqueue_and_keeps_external_wake_intact() {
        let mut inbox = InboxState::default();
        let entry = AgentWakeEntry {
            id: 0,
            operation_id: "agent-wake:0:1".into(),
            agent_id: "agent".into(),
            source_agent_id: "agent-uuid-1".into(),
            binding_identity: "comp".into(),
            origin_epoch_id: 0,
            origin_turn_id: 1,
            prompt: "continue".into(),
            claimed: false,
            span_anchor: None,
        };
        assert_eq!(
            inbox.enqueue_agent_wake(entry.clone()).unwrap(),
            EnqueueWakeOutcome::Enqueued
        );
        assert_eq!(
            inbox.enqueue_agent_wake(entry.clone()).unwrap(),
            EnqueueWakeOutcome::Duplicate
        );
        // Agent Wake stays invisible from InboxSnapshot.items (no synthetic user item).
        assert!(inbox.snapshot().items.is_empty());

        // External StateDelivery::Wake keeps its existing NextTurn/NextStep behavior and beats AgentWake.
        inbox.post(notice()).unwrap();
        assert!(matches!(inbox.next_turn(), Some(TurnEntry::Framework(_))));
        inbox.acknowledge(&[], &[2]);

        // Submitting user input preempts any unclaimed Agent Wake.
        inbox.enqueue("user first".into(), false).unwrap();
        assert!(matches!(inbox.next_turn(), Some(TurnEntry::User(_))));
        inbox.acknowledge(&[3], &[]);
        assert!(inbox.next_turn().is_none());

        // Re-enqueue Agent Wake -> selected when idle & empty -> cleared cleanly by acknowledge.
        assert_eq!(
            inbox.enqueue_agent_wake(entry.clone()).unwrap(),
            EnqueueWakeOutcome::Enqueued
        );
        assert!(matches!(inbox.next_turn(), Some(TurnEntry::AgentWake(_))));
        inbox.acknowledge_agent_wake("agent-wake:0:1");
        assert!(inbox.next_turn().is_none());

        // Ordinal exhaustion returns Err(Error::Limit) instead of collapsing to Preempted.
        inbox.next_id = u64::MAX;
        assert!(matches!(inbox.enqueue_agent_wake(entry), Err(Error::Limit(_))));
    }
}
