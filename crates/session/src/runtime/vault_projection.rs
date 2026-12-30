//! LLM-gateway deterministic projection between canonical `{{secret:<SecretSlotId>}}`
//! and model-facing `VaultSurrogate` (`mc_vault_<kind>_<8hex>`), plus outbound raw-secret
//! literal scrubbing.
//!
//! `Context`, `Journal`, `Audit`, and `tool/secret.rs` always retain canonical
//! `{{secret:<SecretSlotId>}}` placeholders. Never mutates `content.system` or `content.tools`.
use crate::State;
use crate::state::vault::{SecretOrigin, VaultSecretStore};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use microcrab_generate_transport::{Content, ContentItem};
use microcrab_protocol::{
    AssistantPart, AssistantProviderMetadata, InputPart, Response, SessionInput,
    find_vault_surrogates,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Snapshot projection table captured once under the live State lock.
pub(crate) struct VaultProjectionTable {
    slot_to_surrogate: BTreeMap<String, String>,
    surrogate_to_slot: BTreeMap<String, String>,
    /// Parallel literal secret patterns and their replacement `VaultSurrogate`.
    literal_replacements: Vec<String>,
    literal_ac: Option<AhoCorasick>,
}

fn apply_replacement_spans(text: &str, spans: &[(usize, usize, String)]) -> Option<String> {
    if spans.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for (start, end, replacement) in spans {
        out.push_str(&text[cursor..*start]);
        out.push_str(replacement);
        cursor = *end;
    }
    out.push_str(&text[cursor..]);
    Some(out)
}

/// Distribute span replacements computed over concatenated contiguous `AssistantPart` text
/// back across the exact same number of part slots so `parts.len()` and every
/// `replay_hints[*].part_index` stay invariant.
fn distribute_rewritten_spans(
    part_ends: &[usize],
    combined: &str,
    spans: &[(usize, usize, String)],
) -> (Vec<String>, Vec<usize>) {
    let mut out_parts = vec![String::new(); part_ends.len()];
    let part_for_offset = |offset: usize| -> usize {
        part_ends
            .iter()
            .position(|&end| offset < end)
            .unwrap_or_else(|| part_ends.len().saturating_sub(1))
    };
    let push_unmatched = |out: &mut [String], from: usize, to: usize| {
        if from >= to {
            return;
        }
        let mut cur = from;
        let mut idx = 0usize;
        while idx < part_ends.len() && part_ends[idx] <= cur {
            idx += 1;
        }
        while idx < part_ends.len() && cur < to {
            let chunk_end = to.min(part_ends[idx]);
            if chunk_end > cur {
                out[idx].push_str(&combined[cur..chunk_end]);
                cur = chunk_end;
            }
            idx += 1;
        }
    };

    let mut changed_runs = BTreeSet::new();
    let mut cursor = 0usize;
    for (start, end, replacement) in spans {
        push_unmatched(&mut out_parts, cursor, *start);
        let target_idx = part_for_offset(*start);
        out_parts[target_idx].push_str(replacement);
        // Mark every original part overlapped by `[start, end)` as modified.
        let end_probe = end.saturating_sub(1).max(*start);
        let first_touched = part_for_offset(*start);
        let last_touched = part_for_offset(end_probe);
        for touched in first_touched..=last_touched {
            changed_runs.insert(touched);
        }
        cursor = *end;
    }
    push_unmatched(&mut out_parts, cursor, combined.len());
    (out_parts, changed_runs.into_iter().collect())
}

/// Synchronize `AssistantProviderMetadata` across contiguous streamed `Text` and `Reasoning`
/// runs using span replacements without shifting `parts.len()` or `replay_hints[*].part_index`.
/// Removes Anthropic/Google cryptographic reasoning signatures only on mutated reasoning parts.
pub(crate) fn rewrite_assistant_provider_metadata(
    metadata: &mut AssistantProviderMetadata,
    mut spans_for: impl FnMut(&str) -> Vec<(usize, usize, String)>,
    mut rewrite_json: impl FnMut(&mut Value) -> bool,
) -> bool {
    match metadata {
        AssistantProviderMetadata::Neutral {
            parts,
            replay_hints,
        } => {
            let mut changed = false;
            let mut mutated_reasoning_indices = BTreeSet::new();
            let mut pos = 0usize;
            while pos < parts.len() {
                let is_text = matches!(parts[pos], AssistantPart::Text { .. });
                let is_reasoning = matches!(parts[pos], AssistantPart::Reasoning { .. });
                if !is_text && !is_reasoning {
                    pos += 1;
                    continue;
                }
                let run_start = pos;
                let mut combined = String::new();
                let mut part_ends = Vec::new();
                while pos < parts.len() {
                    let piece = match (&parts[pos], is_text) {
                        (AssistantPart::Text { text }, true) => Some(text.as_str()),
                        (AssistantPart::Reasoning { text }, false) => Some(text.as_str()),
                        _ => None,
                    };
                    let Some(piece) = piece else {
                        break;
                    };
                    combined.push_str(piece);
                    part_ends.push(combined.len());
                    pos += 1;
                }
                let spans = spans_for(&combined);
                if spans.is_empty() {
                    continue;
                }
                let (rewritten, touched_local) =
                    distribute_rewritten_spans(&part_ends, &combined, &spans);
                for (offset, new_text) in rewritten.into_iter().enumerate() {
                    let idx = run_start + offset;
                    match &mut parts[idx] {
                        AssistantPart::Text { text } | AssistantPart::Reasoning { text }
                            if *text != new_text =>
                        {
                            *text = new_text;
                            changed = true;
                        }
                        _ => {}
                    }
                }
                if is_reasoning {
                    for local in touched_local {
                        mutated_reasoning_indices.insert(run_start + local);
                    }
                }
            }
            if !mutated_reasoning_indices.is_empty() {
                replay_hints.retain(|hint| {
                    !(mutated_reasoning_indices.contains(&hint.part_index)
                        && hint.scope == "anthropic"
                        && hint.kind == "signature")
                });
                for hint in replay_hints.iter_mut() {
                    if mutated_reasoning_indices.contains(&hint.part_index)
                        && hint.scope == "google"
                        && hint.kind == "shape"
                        && let Some(map) = hint.data.as_object_mut()
                    {
                        map.remove("thoughtSignature");
                    }
                }
            }
            changed
        }
        AssistantProviderMetadata::Google { parts } => {
            let mut changed = false;
            let mut pos = 0usize;
            while pos < parts.len() {
                let kind = parts[pos].as_object().and_then(|obj| {
                    obj.get("text").and_then(Value::as_str)?;
                    Some(obj.get("thought").and_then(Value::as_bool) == Some(true))
                });
                if let Some(is_thought) = kind {
                    let run_start = pos;
                    let mut combined = String::new();
                    let mut part_ends = Vec::new();
                    while pos < parts.len() {
                        let piece = parts[pos].as_object().and_then(|obj| {
                            let thought = obj.get("thought").and_then(Value::as_bool) == Some(true);
                            if thought == is_thought {
                                obj.get("text").and_then(Value::as_str)
                            } else {
                                None
                            }
                        });
                        let Some(piece) = piece else {
                            break;
                        };
                        combined.push_str(piece);
                        part_ends.push(combined.len());
                        pos += 1;
                    }
                    let spans = spans_for(&combined);
                    if !spans.is_empty() {
                        let (rewritten, touched_local) =
                            distribute_rewritten_spans(&part_ends, &combined, &spans);
                        for (offset, new_text) in rewritten.into_iter().enumerate() {
                            let idx = run_start + offset;
                            if let Some(obj) = parts[idx].as_object_mut()
                                && obj.get("text").and_then(Value::as_str)
                                    != Some(new_text.as_str())
                            {
                                obj.insert("text".into(), Value::String(new_text));
                                changed = true;
                            }
                        }
                        if is_thought {
                            for local in touched_local {
                                if let Some(obj) = parts[run_start + local].as_object_mut() {
                                    obj.remove("thoughtSignature");
                                }
                            }
                        }
                    }
                    continue;
                }
                if let Some(obj) = parts[pos].as_object_mut()
                    && let Some(Value::Object(fc)) = obj.get_mut("functionCall")
                    && let Some(args) = fc.get_mut("args")
                {
                    changed |= rewrite_json(args);
                }
                pos += 1;
            }
            changed
        }
    }
}

/// Apply precomputed span edits over concatenated non-reasoning `Text` parts while
/// keeping `parts.len()`, `ToolCall`/`Reasoning` interleaving, and `replay_hints` intact.
pub(crate) fn rewrite_assistant_text_runs(
    metadata: &mut AssistantProviderMetadata,
    spans: &[(usize, usize, String)],
) -> bool {
    if spans.is_empty() {
        return false;
    }
    match metadata {
        AssistantProviderMetadata::Neutral { parts, .. } => {
            let mut combined = String::new();
            let mut part_ends = Vec::new();
            let mut indices = Vec::new();
            for (idx, part) in parts.iter().enumerate() {
                if let AssistantPart::Text { text } = part {
                    combined.push_str(text);
                    part_ends.push(combined.len());
                    indices.push(idx);
                }
            }
            if indices.is_empty() {
                return false;
            }
            let (rewritten, _) = distribute_rewritten_spans(&part_ends, &combined, spans);
            let mut changed = false;
            for (local_idx, new_text) in rewritten.into_iter().enumerate() {
                if let AssistantPart::Text { text } = &mut parts[indices[local_idx]]
                    && *text != new_text
                {
                    *text = new_text;
                    changed = true;
                }
            }
            changed
        }
        AssistantProviderMetadata::Google { parts } => {
            let mut combined = String::new();
            let mut part_ends = Vec::new();
            let mut indices = Vec::new();
            for (idx, part) in parts.iter().enumerate() {
                if let Some(obj) = part.as_object()
                    && obj.get("thought").and_then(Value::as_bool) != Some(true)
                    && let Some(text) = obj.get("text").and_then(Value::as_str)
                {
                    combined.push_str(text);
                    part_ends.push(combined.len());
                    indices.push(idx);
                }
            }
            if indices.is_empty() {
                return false;
            }
            let (rewritten, _) = distribute_rewritten_spans(&part_ends, &combined, spans);
            let mut changed = false;
            for (local_idx, new_text) in rewritten.into_iter().enumerate() {
                if let Some(obj) = parts[indices[local_idx]].as_object_mut()
                    && obj.get("text").and_then(Value::as_str) != Some(new_text.as_str())
                {
                    obj.insert("text".into(), Value::String(new_text));
                    changed = true;
                }
            }
            changed
        }
    }
}

impl VaultProjectionTable {
    pub(crate) fn from_store(store: &VaultSecretStore) -> Option<Self> {
        if !store.has_projection_entries() {
            return None;
        }
        let mut slot_to_surrogate = BTreeMap::new();
        let mut surrogate_to_slot = BTreeMap::new();
        let mut literal_patterns = Vec::new();
        let mut literal_replacements = Vec::new();

        for entry in store.entries().chain(store.transient_entries()) {
            slot_to_surrogate.insert(entry.slot_id.clone(), entry.surrogate.clone());
            surrogate_to_slot.insert(entry.surrogate.clone(), entry.slot_id.clone());
            if let Ok(raw_utf8) = std::str::from_utf8(&entry.raw_bytes)
                && !raw_utf8.is_empty()
                // Skip tiny Client secrets when scrubbing raw literals to avoid corrupting
                // ordinary prose/JSON tokens; explicit {{secret:...}} placeholders always project.
                && (entry.origin == SecretOrigin::Vault || raw_utf8.len() >= 8)
            {
                literal_patterns.push(raw_utf8.to_owned());
                literal_replacements.push(entry.surrogate.clone());
            }
        }
        let literal_ac = if literal_patterns.is_empty() {
            None
        } else {
            AhoCorasickBuilder::new()
                .match_kind(MatchKind::LeftmostLongest)
                .build(&literal_patterns)
                .ok()
        };
        Some(Self {
            slot_to_surrogate,
            surrogate_to_slot,
            literal_replacements,
            literal_ac,
        })
    }

    fn collect_scrub_spans(&self, base: usize, slice: &str, out: &mut Vec<(usize, usize, String)>) {
        let Some(ac) = &self.literal_ac else {
            return;
        };
        for mat in ac.find_iter(slice) {
            out.push((
                base + mat.start(),
                base + mat.end(),
                self.literal_replacements[mat.pattern().as_usize()].clone(),
            ));
        }
    }

    fn outbound_replacement_spans(&self, text: &str) -> Vec<(usize, usize, String)> {
        let mut spans = Vec::new();
        let mut cursor = 0usize;
        if text.contains("{{secret:") {
            for (start, end, key) in crate::runtime::tool::secret::placeholders(text) {
                if start < cursor {
                    continue;
                }
                if let Some(surrogate) = self.slot_to_surrogate.get(key) {
                    self.collect_scrub_spans(cursor, &text[cursor..start], &mut spans);
                    spans.push((start, end, surrogate.clone()));
                    cursor = end;
                }
            }
        }
        self.collect_scrub_spans(cursor, &text[cursor..], &mut spans);
        spans
    }

    fn inbound_replacement_spans(&self, text: &str) -> Vec<(usize, usize, String)> {
        if !text.contains(microcrab_protocol::VAULT_SURROGATE_PREFIX) {
            return Vec::new();
        }
        let mut spans = Vec::new();
        let mut cursor = 0usize;
        for (start, end, _, _) in find_vault_surrogates(text) {
            if start < cursor {
                continue;
            }
            let token = &text[start..end];
            if let Some(slot_id) = self.surrogate_to_slot.get(token) {
                spans.push((start, end, format!("{{{{secret:{slot_id}}}}}")));
                cursor = end;
            }
        }
        spans
    }

    /// Outbound rewrite: `{{secret:<slot_id>}}` → `mc_vault_<kind>_<8hex>`, plus
    /// leftmost-longest raw secret literal scrubbing → `mc_vault_<kind>_<8hex>`.
    /// Raw literal scrubbing runs only on non-placeholder slices so freshly emitted
    /// `mc_vault_<kind>_<8hex>` surrogates are never re-matched by short literals.
    pub(crate) fn project_outbound_text(&self, text: &str) -> Option<String> {
        let spans = self.outbound_replacement_spans(text);
        apply_replacement_spans(text, &spans)
    }

    /// Inbound rewrite: registered `mc_vault_<kind>_<8hex>` → `{{secret:<slot_id>}}`.
    /// Unregistered surrogates are preserved untouched so `tool/secret.rs` fails closed
    /// with the exact `VaultUnlockStatus` diagnostic before tool dispatch.
    pub(crate) fn normalize_inbound_text(&self, text: &str) -> Option<String> {
        let spans = self.inbound_replacement_spans(text);
        apply_replacement_spans(text, &spans)
    }

    fn project_outbound_json(&self, value: &mut Value) -> bool {
        rewrite_json_strings(value, &|text| self.project_outbound_text(text))
    }

    fn normalize_inbound_json(&self, value: &mut Value) -> bool {
        rewrite_json_strings(value, &|text| self.normalize_inbound_text(text))
    }
}

fn rewrite_json_strings(value: &mut Value, f: &impl Fn(&str) -> Option<String>) -> bool {
    match value {
        Value::String(text) => {
            if let Some(replaced) = f(text) {
                *text = replaced;
                true
            } else {
                false
            }
        }
        Value::Array(items) => {
            let mut changed = false;
            for item in items {
                changed |= rewrite_json_strings(item, f);
            }
            changed
        }
        Value::Object(map) => {
            let mut changed = false;
            for val in map.values_mut() {
                changed |= rewrite_json_strings(val, f);
            }
            changed
        }
        _ => false,
    }
}

/// Project outbound `Content` items in-place without mutating `system` or `tools`.
/// Returns `true` when zero-alloc bypass could not be taken and at least one field changed.
pub(crate) fn project_outbound_content(state: &State, content: &mut Content) -> bool {
    let Some(table) = state.with_snapshot(|s| VaultProjectionTable::from_store(&s.vault_store))
    else {
        return false;
    };
    let mut changed = false;
    for item in &mut content.items {
        match item {
            ContentItem::State(_) => {}
            ContentItem::User { parts, .. } => {
                for part in parts {
                    if let InputPart::Text { text } = part
                        && let Some(replaced) = table.project_outbound_text(text)
                    {
                        *text = replaced;
                        changed = true;
                    }
                }
            }
            ContentItem::Assistant {
                content: text,
                tool_calls,
                provider_metadata,
            } => {
                if let Some(replaced) = table.project_outbound_text(text) {
                    *text = replaced;
                    changed = true;
                }
                for call in tool_calls {
                    changed |= table.project_outbound_json(&mut call.arguments);
                }
                if let Some(metadata) = provider_metadata.as_mut() {
                    changed |= rewrite_assistant_provider_metadata(
                        metadata,
                        |s| table.outbound_replacement_spans(s),
                        |v| table.project_outbound_json(v),
                    );
                }
            }
            ContentItem::Tool {
                content: text,
                parts,
                ..
            } => {
                if let Some(replaced) = table.project_outbound_text(text) {
                    *text = replaced;
                    changed = true;
                }
                for part in parts {
                    if let InputPart::Text { text } = part
                        && let Some(replaced) = table.project_outbound_text(text)
                    {
                        *text = replaced;
                        changed = true;
                    }
                }
            }
        }
    }
    changed
}

/// Project an auditor-rewritten JSON `RequestPrepared` body without mutating top-level
/// `system`, `instructions`, or `tools` definitions or system/developer-role items.
pub(crate) fn project_outbound_request_body(state: &State, body: &mut String) -> bool {
    let Some(table) = state.with_snapshot(|s| VaultProjectionTable::from_store(&s.vault_store))
    else {
        return false;
    };
    let Ok(mut root) = serde_json::from_str::<Value>(body) else {
        tracing::warn!("Skipping outbound vault projection on non-JSON RequestPrepared rewrite");
        return false;
    };
    let mut changed = false;
    if let Value::Object(map) = &mut root {
        for (key, value) in map.iter_mut() {
            if matches!(
                key.as_str(),
                "tools" | "system" | "systemInstruction" | "instructions"
            ) {
                continue;
            }
            if matches!(key.as_str(), "messages" | "input")
                && let Value::Array(msgs) = value
            {
                for msg in msgs {
                    if let Value::Object(msg_map) = msg {
                        let is_system = msg_map
                            .get("role")
                            .and_then(Value::as_str)
                            .is_some_and(|r| r == "system" || r == "developer");
                        if is_system {
                            continue;
                        }
                        for (mkey, mval) in msg_map.iter_mut() {
                            if mkey != "role" {
                                changed |= table.project_outbound_json(mval);
                            }
                        }
                    }
                }
                continue;
            }
            changed |= table.project_outbound_json(value);
        }
    }
    if changed && let Ok(encoded) = serde_json::to_string(&root) {
        *body = encoded;
        true
    } else {
        false
    }
}

/// Normalize registered inbound `mc_vault_<kind>_<8hex>` surrogates back to
/// canonical `{{secret:<slot_id>}}` inside `response.content`, `response.tool_calls[*].arguments`,
/// and streamed `response.provider_metadata` (preserving `parts.len()` and `part_index`).
pub(crate) fn normalize_inbound_response(state: &State, response: &mut Response) -> bool {
    let Some(table) = state.with_snapshot(|s| VaultProjectionTable::from_store(&s.vault_store))
    else {
        return false;
    };
    let mut changed = false;
    if let Some(replaced) = table.normalize_inbound_text(&response.content) {
        response.content = replaced;
        changed = true;
    }
    for call in &mut response.tool_calls {
        changed |= table.normalize_inbound_json(&mut call.arguments);
    }
    if let Some(metadata) = response.provider_metadata.as_mut() {
        changed |= rewrite_assistant_provider_metadata(
            metadata,
            |s| table.inbound_replacement_spans(s),
            |v| table.normalize_inbound_json(v),
        );
    }
    changed
}

/// Normalize registered inbound `mc_vault_<kind>_<8hex>` surrogates inside a direct user
/// `SessionInput` back to canonical `{{secret:<slot_id>}}` before admitting to Context/Journal.
pub(crate) fn normalize_inbound_session_input(state: &State, input: &mut SessionInput) -> bool {
    let Some(table) = state.with_snapshot(|s| VaultProjectionTable::from_store(&s.vault_store))
    else {
        return false;
    };
    let mut changed = false;
    for part in &mut input.parts {
        if let InputPart::Text { text } = part
            && let Some(replaced) = table.normalize_inbound_text(text)
        {
            *text = replaced;
            changed = true;
        }
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::vault::{VaultKekSource, VaultUnlockContext};
    use microcrab_generate_transport::Content;
    use microcrab_protocol::ToolCall;
    use serde_json::json;

    fn state_with_secret(seed: u8, kind: &str, raw: &[u8]) -> (State, String, String) {
        let state = State::new(crate::Limits::default());
        state.install_vault_context(VaultUnlockContext {
            kek: VaultKekSource::ProcessIncarnation([seed; 32]),
            owner_digest: b"o".to_vec(),
            session_id: "s".to_owned(),
        });
        let (slot_id, surrogate, _) = state.intern_vault_secret(kind, raw).unwrap();
        (state, slot_id, surrogate)
    }

    #[test]
    fn outbound_and_inbound_projection_round_trips_and_skips_system_tools() {
        let (state, slot_id, surrogate) =
            state_with_secret(3, "key", b"sk-proj-CanarySecret1234567890");

        let mut content = Content {
            epoch: 1,
            subagent: None,
            system: "Keep system literal sk-proj-CanarySecret1234567890".into(),
            tools: Vec::new(),
            max_output_tokens: 128,
            max_bytes: 0,
            turn_id: Some(1),
            round: Some(1),
            items: vec![
                ContentItem::User {
                    parts: vec![InputPart::Text {
                        text: format!(
                            "placeholder={{{{secret:{slot_id}}}}} raw=sk-proj-CanarySecret1234567890"
                        ),
                    }],
                    source: None,
                    envelope: None,
                },
                ContentItem::Tool {
                    call_id: "c1".into(),
                    content: "ok raw=sk-proj-CanarySecret1234567890".into(),
                    parts: Vec::new(),
                },
            ],
        };
        assert!(project_outbound_content(&state, &mut content));
        assert!(content.system.contains("sk-proj-CanarySecret1234567890"));
        let ContentItem::User { parts, .. } = &content.items[0] else {
            panic!("expected user");
        };
        let InputPart::Text { text } = &parts[0] else {
            panic!("expected text");
        };
        assert_eq!(text, &format!("placeholder={surrogate} raw={surrogate}"));

        // Inbound normalizes registered surrogates back to {{secret:slot_id}} and leaves unknown ones intact.
        let mut response = Response {
            content: format!("use {surrogate} and unknown mc_vault_key_deadbeef"),
            tool_calls: vec![ToolCall {
                id: "tc1".into(),
                name: "bash".into(),
                arguments: json!({"cmd": format!("echo {surrogate}")}),
                provider_metadata: None,
            }],
            usage: microcrab_protocol::Usage::default(),
            provider_metadata: None,
        };
        assert!(normalize_inbound_response(&state, &mut response));
        assert_eq!(
            response.content,
            format!("use {{{{secret:{slot_id}}}}} and unknown mc_vault_key_deadbeef")
        );
        assert_eq!(
            response.tool_calls[0].arguments["cmd"],
            format!("echo {{{{secret:{slot_id}}}}}")
        );
    }

    #[test]
    fn request_body_projection_preserves_system_and_tools() {
        let (state, _, surrogate) = state_with_secret(9, "key", b"sk-proj-BodyCanary1234567890");
        let mut body = serde_json::to_string(&json!({
            "tools": [{"name": "x", "desc": "sk-proj-BodyCanary1234567890"}],
            "messages": [
                {"role": "system", "content": "sk-proj-BodyCanary1234567890"},
                {"role": "user", "content": "key is sk-proj-BodyCanary1234567890"}
            ]
        }))
        .unwrap();
        assert!(project_outbound_request_body(&state, &mut body));
        let parsed: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["tools"][0]["desc"], "sk-proj-BodyCanary1234567890");
        assert_eq!(
            parsed["messages"][0]["content"],
            "sk-proj-BodyCanary1234567890"
        );
        assert_eq!(
            parsed["messages"][1]["content"],
            format!("key is {surrogate}")
        );
    }

    #[test]
    fn streamed_provider_metadata_stays_in_sync_inbound_and_outbound() {
        use microcrab_protocol::{AssistantPart, AssistantProviderMetadata, AssistantReplayHint};

        let (state, slot_id, surrogate) =
            state_with_secret(5, "key", b"sk-proj-StreamSyncCanary1234567890");
        let placeholder = format!("{{{{secret:{slot_id}}}}}");

        // 1. Inbound: surrogate split into 1-char streamed text chunks + split reasoning chunk.
        let full_text = format!("Key is {surrogate}!");
        let full_reasoning = format!("Thinking about {surrogate}");
        let mut parts: Vec<AssistantPart> = full_reasoning
            .chars()
            .map(|ch| AssistantPart::Reasoning {
                text: ch.to_string(),
            })
            .collect();
        let text_start_idx = parts.len();
        parts.extend(full_text.chars().map(|ch| AssistantPart::Text {
            text: ch.to_string(),
        }));
        let original_len = parts.len();
        let replay_hints = vec![
            AssistantReplayHint {
                part_index: 0,
                scope: "chat".into(),
                kind: "reasoning_field".into(),
                data: json!("reasoning_content"),
            },
            AssistantReplayHint {
                part_index: full_reasoning.len() - 1,
                scope: "anthropic".into(),
                kind: "signature".into(),
                data: json!("sig-must-drop"),
            },
            AssistantReplayHint {
                part_index: full_reasoning.len() - 2,
                scope: "google".into(),
                kind: "shape".into(),
                data: json!({"thought": true, "thoughtSignature": "gsig-must-drop"}),
            },
        ];
        let mut response = Response {
            content: full_text.clone(),
            tool_calls: Vec::new(),
            usage: microcrab_protocol::Usage::default(),
            provider_metadata: Some(AssistantProviderMetadata::Neutral {
                parts,
                replay_hints,
            }),
        };

        assert!(normalize_inbound_response(&state, &mut response));
        assert_eq!(response.content, format!("Key is {placeholder}!"));
        let meta = response.provider_metadata.as_ref().unwrap();
        meta.validate_projection(&response.content, &response.tool_calls)
            .expect("validate_projection must pass after inbound normalization");
        let AssistantProviderMetadata::Neutral {
            parts,
            replay_hints,
        } = meta
        else {
            panic!("expected neutral");
        };
        assert_eq!(parts.len(), original_len);
        assert!(text_start_idx > 0);
        let joined_reasoning: String = parts
            .iter()
            .filter_map(|p| match p {
                AssistantPart::Reasoning { text } => Some(text.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(joined_reasoning, format!("Thinking about {placeholder}"));
        assert!(
            replay_hints
                .iter()
                .any(|h| h.scope == "chat" && h.kind == "reasoning_field")
        );
        assert!(
            !replay_hints
                .iter()
                .any(|h| h.scope == "anthropic" && h.kind == "signature")
        );
        let google_hint = replay_hints.iter().find(|h| h.scope == "google").unwrap();
        assert!(google_hint.data.get("thoughtSignature").is_none());

        // 2. Outbound replay: placeholder split back across parts projects identically to content.
        let mut content = Content {
            epoch: 1,
            subagent: None,
            system: "sys".into(),
            tools: Vec::new(),
            max_output_tokens: 128,
            max_bytes: 0,
            turn_id: Some(1),
            round: Some(1),
            items: vec![ContentItem::Assistant {
                content: response.content.clone(),
                tool_calls: Vec::new(),
                provider_metadata: response.provider_metadata.clone(),
            }],
        };
        assert!(project_outbound_content(&state, &mut content));
        let ContentItem::Assistant {
            content: out_text,
            tool_calls,
            provider_metadata: Some(out_meta),
        } = &content.items[0]
        else {
            panic!("expected assistant");
        };
        assert_eq!(out_text, &full_text);
        out_meta
            .validate_projection(out_text, tool_calls)
            .expect("validate_projection must pass after outbound projection");
    }

    #[test]
    fn inbound_session_input_normalizes_secret_links() {
        let (state, slot_id, surrogate) = state_with_secret(8, "sec", b"my-client-secret-value");
        let mut input = SessionInput::text(format!("Save [MY_KEY](secret:{surrogate}) to .env"));
        assert!(normalize_inbound_session_input(&state, &mut input));
        let InputPart::Text { text } = &input.parts[0] else {
            panic!("expected text");
        };
        assert_eq!(
            text,
            &format!("Save [MY_KEY](secret:{{{{secret:{slot_id}}}}}) to .env")
        );
    }
}
