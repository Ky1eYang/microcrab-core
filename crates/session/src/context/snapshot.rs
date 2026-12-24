//! Versioned storage projection; live handles and pending tool calls are never serialized.
use super::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Frozen epoch definitions share immutable storage between append captures.
/// Editing a snapshot detaches the map, invalidating pointer-based reuse.
#[derive(Clone, Debug, Default)]
pub struct HistoricalTools(Arc<BTreeMap<u64, Vec<ToolDefinition>>>);

impl HistoricalTools {
    pub fn same_capture(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0) || (self.is_empty() && other.is_empty())
    }
}

impl std::ops::Deref for HistoricalTools {
    type Target = BTreeMap<u64, Vec<ToolDefinition>>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for HistoricalTools {
    fn deref_mut(&mut self) -> &mut Self::Target {
        Arc::make_mut(&mut self.0)
    }
}

impl From<BTreeMap<u64, Vec<ToolDefinition>>> for HistoricalTools {
    fn from(catalogs: BTreeMap<u64, Vec<ToolDefinition>>) -> Self {
        Self(Arc::new(catalogs))
    }
}

impl Serialize for HistoricalTools {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.as_ref().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for HistoricalTools {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        BTreeMap::deserialize(deserializer).map(Self::from)
    }
}

/// Explicit provenance for the retained summary baseline; never a model message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompactionMarker {
    pub id: String,
    pub epoch: u64,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger: Option<microcrab_agent_types::CompactTrigger>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextSnapshot {
    pub epoch: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub baseline_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_evidence: Option<ContextUsageEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_compaction_attempt: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub auto_compaction_retry: bool,
    #[serde(default)]
    pub pending_epoch: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_epoch_reason: Option<microcrab_agent_types::EpochReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compaction: Option<CompactionMarker>,
    pub system: String,
    pub items: SnapshotItems,
    pub tools: Vec<ToolDefinition>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub historical_tools: HistoricalTools,
    pub committed_state: Option<Value>,
    pub used_call_ids: SnapshotCallIds,
    #[serde(default, skip_serializing_if = "SnapshotCallIds::is_empty")]
    pub retired_call_ids: SnapshotCallIds,
    pub max_bytes: usize,
}
fn is_false(value: &bool) -> bool {
    !*value
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

pub(super) struct Validation {
    catalog: Vec<u8>,
    historical_tools: HistoricalTools,
    state: Option<Value>,
    calls: SnapshotCallIds,
    retired: SnapshotCallIds,
    leading_state: bool,
    compaction: Option<CompactionMarker>,
    usage_evidence: Option<ContextUsageEvidence>,
}

struct ValidatedPrefix<'a> {
    proof: &'a Validation,
    added_calls: Vec<String>,
    complete: bool,
}

#[cfg(test)]
std::thread_local! {
    static RESTORE_ITEM_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(super) fn reset_restore_item_visits() {
    RESTORE_ITEM_VISITS.with(|visits| visits.set(0));
}

#[cfg(test)]
pub(super) fn restore_item_visits() -> usize {
    RESTORE_ITEM_VISITS.with(|visits| visits.get())
}

#[cfg(test)]
fn record_restore_item_visit() {
    RESTORE_ITEM_VISITS.with(|visits| visits.set(visits.get() + 1));
}

impl ContextSnapshot {
    fn catalog_bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(serde_json::to_vec(&(
            &self.system,
            &self.tools,
            self.epoch,
            self.baseline_generation,
            self.pending_epoch,
            self.max_bytes,
        ))?)
    }

    fn validated_prefix(&self, catalog: &[u8]) -> Option<ValidatedPrefix<'_>> {
        // A newly measured request may reuse its live proof only on this exact
        // capture and catalog. Caller edits, including replacement witnesses,
        // otherwise force full validation of the measured material.
        let measured = self
            .items
            .measured
            .as_deref()
            .is_some_and(|(header, witness)| {
                header.as_slice() == catalog && self.usage_evidence.as_ref() == Some(witness)
            });
        let matches = |p: &&Validation| {
            p.catalog == catalog
                && p.historical_tools.same_capture(&self.historical_tools)
                && p.retired.same_capture(&self.retired_call_ids)
                && p.compaction == self.compaction
                && (p.usage_evidence == self.usage_evidence
                    || self.usage_evidence.is_none()
                    || measured)
        };
        if let Some(proof) = self.items.validated.get().filter(matches)
            && proof.calls.same_capture(&self.used_call_ids)
        {
            return Some(ValidatedPrefix {
                proof,
                added_calls: Vec::new(),
                complete: true,
            });
        }
        let proof = self.items.previous.as_ref()?.get().filter(matches)?;
        let added_calls = self.used_call_ids.additions_since(&proof.calls)?;
        Some(ValidatedPrefix {
            proof,
            added_calls,
            complete: false,
        })
    }

    pub fn validate(&self) -> Result<(), Error> {
        let catalog = self.catalog_bytes()?;
        let prior = self.validated_prefix(&catalog);
        let context = Context::restore_snapshot(self.clone(), prior, true)?;
        let _ = self.items.validated.set(Validation {
            catalog,
            historical_tools: self.historical_tools.clone(),
            state: context.committed_state,
            calls: self.used_call_ids.clone(),
            retired: self.retired_call_ids.clone(),
            leading_state: matches!(self.items.tail().last(), Some(ContentItem::State(_))),
            compaction: context.compaction,
            // A legacy mismatch is retired during restoration. Cache the effective
            // evidence so a descendant cannot treat the invalid source as verified.
            usage_evidence: context.usage_evidence,
        });
        Ok(())
    }
}
impl Context {
    pub fn snapshot(&self) -> Result<ContextSnapshot, Error> {
        self.require_settled()?;
        let mut snapshot = ContextSnapshot {
            epoch: self.epoch,
            baseline_generation: self.baseline_generation,
            usage_evidence: self.usage_evidence.clone(),
            auto_compaction_attempt: self.auto_compaction_attempt.clone(),
            auto_compaction_retry: self.auto_compaction_retry,
            pending_epoch: self.pending_epoch,
            pending_epoch_reason: self.pending_epoch_reason,
            compaction: self.compaction.clone(),
            system: self.system.clone(),
            items: self.snapshot_cache.capture(&self.items),
            tools: self.tools.clone(),
            historical_tools: self.historical_tools.clone(),
            committed_state: self.committed_state.clone(),
            used_call_ids: self.used_call_ids.snapshot(),
            retired_call_ids: self.retired_call_ids.clone(),
            max_bytes: self.max_bytes,
        };
        snapshot.items.measured = if let Some(witness) = &self.usage_evidence
            && self.usage_evidence_certified
        {
            Some(Arc::new((snapshot.catalog_bytes()?, witness.clone())))
        } else {
            None
        };
        Ok(snapshot)
    }
    pub fn from_snapshot(snapshot: ContextSnapshot) -> Result<Self, Error> {
        Self::restore_snapshot(snapshot, None, false)
    }

    fn restore_snapshot(
        snapshot: ContextSnapshot,
        prior: Option<ValidatedPrefix<'_>>,
        validate_only: bool,
    ) -> Result<Self, Error> {
        let prefix_certificate_reused = prior.is_some();
        let mut context =
            Self::with_frozen_tools(snapshot.system, snapshot.tools, snapshot.max_bytes)?;
        context.epoch = snapshot.epoch;
        context.baseline_generation = snapshot.baseline_generation;
        if snapshot
            .auto_compaction_attempt
            .as_ref()
            .is_some_and(|value| value.len() > 4096 || value.contains('\0'))
        {
            return Err(Error::protocol(
                "invalid automatic compaction attempt witness",
            ));
        }
        if snapshot.auto_compaction_retry && snapshot.auto_compaction_attempt.is_none() {
            return Err(Error::protocol(
                "compaction retry has no durable attempt witness",
            ));
        }
        context.auto_compaction_retry = snapshot.auto_compaction_retry;
        context.auto_compaction_attempt = snapshot.auto_compaction_attempt;
        context.pending_epoch = snapshot.pending_epoch;
        context.pending_epoch_reason = snapshot.pending_epoch_reason;
        if !prefix_certificate_reused {
            for (epoch, tools) in snapshot.historical_tools.iter() {
                if *epoch > snapshot.epoch {
                    return Err(Error::protocol(
                        "historical tool epoch exceeds Context epoch",
                    ));
                }
                Self::with_frozen_tools(context.system.clone(), tools.clone(), context.max_bytes)?;
            }
        }
        context.historical_tools = snapshot.historical_tools;
        if !snapshot.retired_call_ids.is_empty() && snapshot.baseline_generation == 0 {
            return Err(Error::protocol(
                "retired call identities require a Context baseline generation",
            ));
        }
        context.retired_call_ids = snapshot.retired_call_ids.clone();
        let mut observed = HashSet::new();
        let mut projected = prior.as_ref().and_then(|p| p.proof.state.clone());
        let mut leading_state = prior.as_ref().is_some_and(|p| p.proof.leading_state);
        let items = if let Some(prefix) = &prior {
            if prefix.complete {
                &[][..]
            } else {
                snapshot.items.tail()
            }
        } else {
            observed.extend(snapshot.retired_call_ids.iter().cloned());
            snapshot.items.as_slice()
        };
        for item in items {
            #[cfg(test)]
            record_restore_item_visit();
            match item {
                ContentItem::State(frame) => {
                    leading_state = true;
                    context.require_settled()?;
                    match frame {
                        StateFrame::StateSnapshot { state } => {
                            let advances_epoch =
                                projected.as_ref().is_some_and(|previous| {
                                    match (
                                        previous.pointer("/session/epoch").and_then(Value::as_u64),
                                        state.pointer("/session/epoch").and_then(Value::as_u64),
                                    ) {
                                        (Some(before), Some(after)) => {
                                            after > before && after <= snapshot.epoch
                                        }
                                        _ => false,
                                    }
                                });
                            if (projected.is_some() && !advances_epoch) || !state.is_object() {
                                return Err(Error::protocol("invalid restored state snapshot"));
                            }
                            projected = Some(state.clone());
                        }
                        StateFrame::StatePatch { .. } => {
                            let state = projected
                                .as_mut()
                                .ok_or_else(|| Error::protocol("state patch precedes snapshot"))?;
                            microcrab_generate_transport::apply_state_patch(state, frame)
                                .map_err(Error::protocol)?;
                        }
                    }
                }
                ContentItem::User {
                    parts,
                    source,
                    envelope,
                } => {
                    if matches!(envelope, Some(CarrierEnvelopeVersion::Important { .. }))
                        && (!leading_state || source.is_some())
                    {
                        return Err(Error::protocol(
                            "restored important input requires a fresh State frame and a direct user carrier",
                        ));
                    }
                    leading_state = false;
                    context.require_settled()?;
                    crate::admission::input::validate_historical(&SessionInput {
                        parts: parts.clone(),
                        variables: Default::default(),
                    })?;
                }
                ContentItem::Assistant {
                    content,
                    tool_calls,
                    provider_metadata,
                } => {
                    context.require_settled()?;
                    leading_state = false;
                    let response = Response {
                        provider_metadata: provider_metadata.clone(),
                        content: content.clone(),
                        tool_calls: tool_calls.clone(),
                        usage: Default::default(),
                    };
                    let item_epoch = projected
                        .as_ref()
                        .and_then(|state| state.pointer("/session/epoch"))
                        .and_then(Value::as_u64)
                        .unwrap_or(snapshot.epoch);
                    let tools = context
                        .historical_tools
                        .get(&item_epoch)
                        .unwrap_or(&context.tools);
                    validate_response(&response, tools)?;
                    for call in tool_calls {
                        if !observed.insert(call.id.clone()) {
                            return Err(Error::protocol("reused restored tool call id"));
                        }
                        context.pending_calls.insert(call.id.clone());
                    }
                }
                ContentItem::Tool {
                    call_id,
                    parts,
                    content: _,
                } => {
                    leading_state = false;
                    crate::admission::image::validate_tool_parts(parts)?;
                    if !context.pending_calls.remove(call_id) {
                        return Err(Error::protocol("orphan restored tool result"));
                    }
                }
            }
        }
        context.require_settled()?;
        // Every certified addition passed the live duplicate index before its
        // segment was linked. Match that exact delta to the observed tail. A
        // detached snapshot must match every call, including retired identities.
        let calls_match = if let Some(prefix) = prior {
            observed.len() == prefix.added_calls.len()
                && prefix.added_calls.iter().all(|id| observed.contains(id))
        } else {
            observed.len() == snapshot.used_call_ids.len()
                && snapshot
                    .used_call_ids
                    .iter()
                    .all(|id| observed.contains(id))
        };
        if !calls_match || projected != snapshot.committed_state {
            return Err(Error::protocol("restored Context baseline mismatch"));
        }
        if let Some(marker) = &snapshot.compaction {
            use sha2::{Digest, Sha256};
            let summary_id = format!("{:x}", Sha256::digest(marker.summary.as_bytes()));
            let baseline = if prefix_certificate_reused {
                None
            } else {
                snapshot.items.iter().find_map(|item| {
                    #[cfg(test)]
                    record_restore_item_visit();
                    match item {
                        ContentItem::User { parts, .. } => Some(parts),
                        _ => None,
                    }
                })
            };
            if marker.epoch > snapshot.epoch
                || marker.id != format!("compact-{}-{summary_id}", marker.epoch)
                || (!prefix_certificate_reused
                    && baseline
                        != Some(&vec![InputPart::Text {
                            text: marker.summary.clone(),
                        }]))
            {
                return Err(Error::protocol("restored compaction provenance mismatch"));
            }
        }
        context.compaction = snapshot.compaction;
        if !validate_only || !prefix_certificate_reused {
            context.items = snapshot.items.to_vec();
        }
        if !validate_only {
            context.used_call_ids =
                call_ids::CallIdIndex::from_validated(observed, snapshot.used_call_ids);
            context.snapshot_cache.seed(snapshot.items.clone());
        }
        context.committed_state = snapshot.committed_state;
        context.usage_evidence = snapshot.usage_evidence;
        context.restore_usage_evidence(prefix_certificate_reused)?;
        Ok(context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use microcrab_protocol::{ToolCall, Usage};
    use serde_json::json;

    #[test]
    fn certified_calls_and_measurements_validate_only_the_new_tail() {
        let tool = ToolDefinition {
            name: "echo".into(),
            description: "Echo".into(),
            parameters: json!({"type":"object"}),
            attachment_types: Vec::new(),
        };
        let mut live = Context::new("sys".into(), vec![tool.clone()], 1 << 20).unwrap();
        live.historical_tools.insert(0, vec![tool]);
        live.admit_user("hello", &json!({"n":0})).unwrap();
        let mut prior = live.snapshot().unwrap();
        prior.validate().unwrap();
        for n in 0..64 {
            let id = format!("call-{n}");
            let route = Some("fixture:model".to_owned());
            let evidence = live.capture_usage_request(route.clone()).unwrap();
            let response = Response {
                content: String::new(),
                tool_calls: vec![ToolCall {
                    id: id.clone(),
                    name: "echo".into(),
                    arguments: json!({}),
                    provider_metadata: None,
                }],
                provider_metadata: None,
                usage: Usage {
                    samples: 1,
                    input_tokens: Some(50),
                    ..Default::default()
                },
            };
            live.append_response(&response).unwrap();
            live.accept_usage_request(evidence, route, &response.usage)
                .unwrap();
            live.append_tool_result(id.clone(), "ok".into()).unwrap();
            let next = live.snapshot().unwrap();
            assert!(next.usage_evidence.is_some());
            assert!(next.historical_tools.same_capture(&prior.historical_tools));
            assert_eq!(
                next.used_call_ids.additions_since(&prior.used_call_ids),
                Some(vec![id])
            );
            reset_restore_item_visits();
            next.validate().unwrap();
            next.validate().unwrap();
            assert_eq!(restore_item_visits(), 2);
            prior = next;
        }
        let mut forged = prior.clone();
        forged.used_call_ids.remove("call-0");
        forged.used_call_ids.insert("unobserved".into());
        assert!(forged.validate().is_err());
        let mut forged = prior.clone();
        forged.historical_tools.insert(0, Vec::new());
        assert!(forged.validate().is_err());
        let mut forged = prior.clone();
        let mut evidence = serde_json::to_value(forged.usage_evidence.as_ref().unwrap()).unwrap();
        evidence["fingerprint"] = json!("0".repeat(64));
        forged.usage_evidence = Some(serde_json::from_value(evidence).unwrap());
        assert!(forged.validate().is_err());
        let raw = serde_json::to_vec(&prior).unwrap();
        let cold: ContextSnapshot = serde_json::from_slice(&raw).unwrap();
        reset_restore_item_visits();
        cold.validate().unwrap();
        assert_eq!(restore_item_visits(), cold.items.len());
        let recovered = Context::from_snapshot(cold).unwrap();
        assert_eq!(
            serde_json::to_vec(&recovered.snapshot().unwrap()).unwrap(),
            raw
        );
    }
}
