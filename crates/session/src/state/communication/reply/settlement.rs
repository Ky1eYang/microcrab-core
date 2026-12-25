//! The live Turn and a dormant authenticated close share one durable transition.
use super::{
    AgentId, DialogueAdmissionKey, DialogueReplyMutation, DialogueReplyStore,
    DialogueTerminalReason, DurableDialogueReply, Error,
};
use crate::observation::diagnostics::EffectKnowledge;
use std::time::{SystemTime, UNIX_EPOCH};

/// Close one already bound reply channel. The embedding owner must first
/// authenticate the exact retained admission and hold its authority and
/// lifecycle fences through this call. Use Session::close_bound_dialogue while
/// the Session is live to synchronize its runtime eligibility as well.
///
/// None means the consuming Turn has not bound a reply. Never open a record,
/// withdraw a message or schedule a Turn on behalf of a close request.
pub async fn close_bound_dialogue(
    store: &dyn DialogueReplyStore,
    agent_id: &AgentId,
    key: &DialogueAdmissionKey,
) -> Result<Option<DurableDialogueReply>, Error> {
    key.validate()?;
    let Some(record) = store.load(agent_id, key).await? else {
        return Ok(None);
    };
    record.validate_exact(agent_id, key)?;
    settle_bound(store, record, DialogueTerminalReason::Completed)
        .await
        .map(Some)
}

/// Make at most one write. On a competing transition or ambiguous ACK, only a
/// durable terminal extending this exact binding and chunk prefix is a winner.
pub(crate) async fn settle_bound(
    store: &dyn DialogueReplyStore,
    record: DurableDialogueReply,
    reason: DialogueTerminalReason,
) -> Result<DurableDialogueReply, Error> {
    if record.terminal().is_some() {
        return Ok(record);
    }
    let binding = record.binding();
    let mutation = DialogueReplyMutation::Settle {
        binding: binding.clone(),
        expected_revision: record.revision(),
        reason,
        at_ms: now_ms()?,
    };
    let expected = mutation.clone().apply(Some(&record))?;
    let cause = match store.apply(mutation).await {
        Ok(write) if write.record() == expected.record() => return Ok(write.into_record()),
        Ok(_) => Error::protocol("external dialogue settlement acknowledgment differs"),
        Err(error) => error,
    };
    match store.load(binding.agent_id(), binding.admission()).await {
        Ok(Some(winner))
            if winner.binding() == binding
                && winner.terminal().is_some()
                && winner.chunks().starts_with(record.chunks()) =>
        {
            winner.validate().map_err(uncertain)?;
            Ok(winner)
        }
        Ok(_) => Err(uncertain(cause)),
        Err(observation) => {
            tracing::warn!(reason = %observation.diagnostic_reason(), "could not observe dialogue settlement");
            Err(uncertain(cause))
        }
    }
}

pub(crate) fn uncertain(error: Error) -> Error {
    let mut diagnostic = error.tool_diagnostic();
    diagnostic.effects = EffectKnowledge::MayHaveOccurred;
    diagnostic.retryable = Some(false);
    Error::diagnostic(diagnostic)
}

pub(crate) fn now_ms() -> Result<u64, Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
        .ok_or_else(|| Error::lifecycle("external dialogue timestamp is out of range"))
}
