//! Session-owned revisioned Round snapshots and bounded Rhai query/patch primitives.
pub(crate) mod streaming;
#[cfg(test)]
mod tests;
pub(crate) mod vars;

use crate::Error;
use crate::budget::{LimitKind, reject};
use microcrab_agent_types::RoundEdge;
use microcrab_generate_transport::{Content, ContentItem};
use microcrab_protocol::{InputPart, Response};
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

pub(crate) use streaming::{StreamingFieldScanner, StreamingMatch, StreamingPattern};
pub(crate) use vars::{StagedRoundVars, StagedVariableView};

/// Bounded snapshot inspection, regex, copy and patch limits enforced by Session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RoundSnapshotLimits {
    pub(crate) max_matches_per_grep: usize,
    pub(crate) max_regex_size_bytes: usize,
    pub(crate) max_pattern_bytes: usize,
    pub(crate) max_text_copy_bytes: usize,
    pub(crate) max_total_copied_bytes: usize,
    pub(crate) max_patches_per_batch: usize,
    pub(crate) max_total_patches: usize,
    pub(crate) max_output_growth_bytes: usize,
    pub(crate) max_streaming_tail_bytes: usize,
    pub(crate) max_total_snapshot_bytes: usize,
}

impl RoundSnapshotLimits {
    pub(crate) fn for_context_budget(max_context_bytes: usize) -> Self {
        Self {
            max_matches_per_grep: 256,
            max_regex_size_bytes: 64 * 1024,
            max_pattern_bytes: 1024,
            max_text_copy_bytes: 64 * 1024,
            max_total_copied_bytes: 256 * 1024,
            max_patches_per_batch: 256,
            max_total_patches: 1024,
            max_output_growth_bytes: 256 * 1024,
            max_streaming_tail_bytes: 4096,
            max_total_snapshot_bytes: max_context_bytes,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RoundSnapshotIdentity {
    pub(crate) session_id: String,
    pub(crate) epoch_id: u64,
    pub(crate) turn_id: u64,
    pub(crate) round_id: u64,
    pub(crate) edge: RoundEdge,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RoundScope {
    pub(crate) session_id: String,
    pub(crate) epoch_id: u64,
    pub(crate) turn_id: u64,
    pub(crate) round_id: u64,
    pub(crate) edge: RoundEdge,
    pub(crate) revision: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct RoundFieldInfo {
    pub(crate) name: String,
    pub(crate) byte_len: usize,
    pub(crate) revision: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct RoundGrepMatch {
    pub(crate) field: String,
    pub(crate) start: usize,
    pub(crate) len: usize,
    pub(crate) revision: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RoundPatch {
    pub(crate) field: String,
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) replacement: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct RoundPatchOutcome {
    pub(crate) revision: u64,
    pub(crate) applied: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct RoundMaskOutcome {
    pub(crate) revision: u64,
    pub(crate) changed_fields: usize,
    pub(crate) masked_count: usize,
    pub(crate) findings: Vec<crate::runtime::vault_engine::VaultFinding>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub(crate) struct RoundSnapshotMetrics {
    pub(crate) copied_bytes: usize,
    pub(crate) total_patches: usize,
    pub(crate) revision: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SnapshotOpError {
    Unavailable(String),
    InvalidArgument(String),
    Limit(String),
}

#[derive(Clone, Debug)]
struct FieldState {
    text: String,
    scanners: BTreeMap<String, StreamingFieldScanner>,
    /// Ordered batches of non-overlapping `(start, end, replacement)` byte spans
    /// applied to `text` since snapshot creation, replayed onto `AssistantProviderMetadata`
    /// without collapsing or resizing part arrays.
    edits: Vec<Vec<(usize, usize, String)>>,
}

impl FieldState {
    fn new(text: String) -> Self {
        Self {
            text,
            scanners: BTreeMap::new(),
            edits: Vec::new(),
        }
    }
}

struct SnapshotInner {
    identity: RoundSnapshotIdentity,
    limits: RoundSnapshotLimits,
    revision: u64,
    revoked: bool,
    fields: BTreeMap<String, FieldState>,
    streaming_patterns: BTreeMap<String, StreamingPattern>,
    initial_total_bytes: usize,
    total_bytes: usize,
    copied_bytes: usize,
    total_patches: usize,
}

/// Session-owned thread-safe handle to the active Round's editable text snapshot.
#[derive(Clone)]
pub(crate) struct RoundSnapshotHandle {
    inner: Arc<Mutex<SnapshotInner>>,
}

/// RAII expiry guard clearing snapshot buffers and revoking handles on every exit.
pub(crate) struct RoundSnapshotGuard {
    handle: RoundSnapshotHandle,
}

impl RoundSnapshotGuard {
    pub(crate) fn new(handle: RoundSnapshotHandle) -> Self {
        Self { handle }
    }
}

impl Drop for RoundSnapshotGuard {
    fn drop(&mut self) {
        self.handle.revoke_and_clear();
    }
}

impl RoundSnapshotHandle {
    pub(crate) fn from_content(
        identity: RoundSnapshotIdentity,
        content: &Content,
        limits: RoundSnapshotLimits,
    ) -> Result<Self, Error> {
        if identity.edge != RoundEdge::BeforeRound {
            return Err(Error::config("content snapshot requires before-round edge"));
        }
        let mut fields = BTreeMap::new();
        let mut total_bytes = 0usize;
        for (item_idx, item) in content.items.iter().enumerate() {
            match item {
                ContentItem::State(_) => {}
                ContentItem::User { parts, .. } => {
                    for (part_idx, part) in parts.iter().enumerate() {
                        if let InputPart::Text { text } = part {
                            let name = format!("items[{item_idx}].parts[{part_idx}].text");
                            total_bytes = total_bytes.checked_add(text.len()).ok_or_else(|| {
                                reject(LimitKind::Arithmetic, "snapshot byte overflow")
                            })?;
                            fields.insert(name, FieldState::new(text.clone()));
                        }
                    }
                }
                ContentItem::Assistant { content: text, .. } => {
                    let name = format!("items[{item_idx}].content");
                    total_bytes = total_bytes
                        .checked_add(text.len())
                        .ok_or_else(|| reject(LimitKind::Arithmetic, "snapshot byte overflow"))?;
                    fields.insert(name, FieldState::new(text.clone()));
                }
                ContentItem::Tool {
                    content: text,
                    parts,
                    ..
                } => {
                    let name = format!("items[{item_idx}].content");
                    total_bytes = total_bytes
                        .checked_add(text.len())
                        .ok_or_else(|| reject(LimitKind::Arithmetic, "snapshot byte overflow"))?;
                    fields.insert(name, FieldState::new(text.clone()));
                    for (part_idx, part) in parts.iter().enumerate() {
                        if let InputPart::Text { text } = part {
                            let name = format!("items[{item_idx}].parts[{part_idx}].text");
                            total_bytes = total_bytes.checked_add(text.len()).ok_or_else(|| {
                                reject(LimitKind::Arithmetic, "snapshot byte overflow")
                            })?;
                            fields.insert(name, FieldState::new(text.clone()));
                        }
                    }
                }
            }
        }
        Ok(Self::from_fields(identity, fields, total_bytes, limits))
    }

    pub(crate) fn from_response(
        identity: RoundSnapshotIdentity,
        response: &Response,
        limits: RoundSnapshotLimits,
    ) -> Result<Self, Error> {
        if identity.edge != RoundEdge::AfterRound {
            return Err(Error::config("response snapshot requires after-round edge"));
        }
        let mut fields = BTreeMap::new();
        let mut total_bytes = response.content.len();
        fields.insert(
            "response.content".to_owned(),
            FieldState::new(response.content.clone()),
        );
        for (idx, call) in response.tool_calls.iter().enumerate() {
            let prefix = format!("tool_calls[{idx}].arguments");
            collect_json_strings(&prefix, &call.arguments, &mut fields, &mut total_bytes)?;
        }
        Ok(Self::from_fields(identity, fields, total_bytes, limits))
    }

    fn from_fields(
        identity: RoundSnapshotIdentity,
        fields: BTreeMap<String, FieldState>,
        total_bytes: usize,
        limits: RoundSnapshotLimits,
    ) -> Self {
        Self {
            inner: Arc::new(Mutex::new(SnapshotInner {
                identity,
                limits,
                revision: 1,
                revoked: false,
                fields,
                streaming_patterns: BTreeMap::new(),
                initial_total_bytes: total_bytes,
                total_bytes,
                copied_bytes: 0,
                total_patches: 0,
            })),
        }
    }

    pub(crate) fn metrics(&self) -> RoundSnapshotMetrics {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        RoundSnapshotMetrics {
            copied_bytes: inner.copied_bytes,
            total_patches: inner.total_patches,
            revision: inner.revision,
        }
    }

    pub(crate) fn revoke_and_clear(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.revoked = true;
        inner.fields.clear();
        inner.streaming_patterns.clear();
        inner.total_bytes = 0;
    }

    pub(crate) fn fields(
        &self,
        scope: &RoundScope,
    ) -> Result<Vec<RoundFieldInfo>, SnapshotOpError> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.verify_scope(scope)?;
        Ok(inner
            .fields
            .iter()
            .map(|(name, entry)| RoundFieldInfo {
                name: name.clone(),
                byte_len: entry.text.len(),
                revision: inner.revision,
            })
            .collect())
    }

    pub(crate) fn grep(
        &self,
        scope: &RoundScope,
        field: Option<&str>,
        pattern: &str,
        max_matches: Option<usize>,
    ) -> Result<Vec<RoundGrepMatch>, SnapshotOpError> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.verify_scope(scope)?;
        if pattern.is_empty() {
            return Err(SnapshotOpError::InvalidArgument(
                "round::grep requires a nonempty pattern".into(),
            ));
        }
        if pattern.len() > inner.limits.max_pattern_bytes {
            return Err(SnapshotOpError::Limit(format!(
                "round::grep pattern exceeds {} bytes",
                inner.limits.max_pattern_bytes
            )));
        }
        let max_allowed = match max_matches {
            Some(0) => {
                return Err(SnapshotOpError::InvalidArgument(
                    "round::grep max_matches must be positive".into(),
                ));
            }
            Some(requested) if requested > inner.limits.max_matches_per_grep => {
                return Err(SnapshotOpError::Limit(format!(
                    "round::grep max_matches {requested} exceeds limit {}",
                    inner.limits.max_matches_per_grep
                )));
            }
            Some(requested) => requested,
            None => inner.limits.max_matches_per_grep,
        };
        let compiled = RegexBuilder::new(pattern)
            .size_limit(inner.limits.max_regex_size_bytes)
            .dfa_size_limit(inner.limits.max_regex_size_bytes)
            .nest_limit(32)
            .build()
            .map_err(|err| SnapshotOpError::InvalidArgument(format!("invalid regex: {err}")))?;

        let target_fields: Vec<(&String, &FieldState)> = if let Some(name) = field {
            let entry = inner.fields.get(name).ok_or_else(|| {
                SnapshotOpError::InvalidArgument(format!("unknown round field `{name}`"))
            })?;
            vec![(
                inner
                    .fields
                    .get_key_value(name)
                    .expect("checked field existence")
                    .0,
                entry,
            )]
        } else {
            inner.fields.iter().collect()
        };

        let mut results = Vec::new();
        for (name, entry) in target_fields {
            for found in compiled.find_iter(&entry.text) {
                if results.len() >= max_allowed {
                    return Err(SnapshotOpError::Limit(format!(
                        "round::grep match count exceeded {max_allowed}"
                    )));
                }
                results.push(RoundGrepMatch {
                    field: name.clone(),
                    start: found.start(),
                    len: found.len(),
                    revision: inner.revision,
                });
            }
        }
        Ok(results)
    }

    pub(crate) fn text(
        &self,
        scope: &RoundScope,
        field: &str,
        start: usize,
        len: usize,
    ) -> Result<String, SnapshotOpError> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.verify_scope(scope)?;
        let entry = inner.fields.get(field).ok_or_else(|| {
            SnapshotOpError::InvalidArgument(format!("unknown round field `{field}`"))
        })?;
        let end = start
            .checked_add(len)
            .ok_or_else(|| SnapshotOpError::InvalidArgument("round::text range overflow".into()))?;
        if end > entry.text.len() {
            return Err(SnapshotOpError::InvalidArgument(
                "round::text range exceeds field bounds".into(),
            ));
        }
        if !entry.text.is_char_boundary(start) || !entry.text.is_char_boundary(end) {
            return Err(SnapshotOpError::InvalidArgument(
                "round::text span splits a UTF-8 codepoint".into(),
            ));
        }
        if len > inner.limits.max_text_copy_bytes {
            return Err(SnapshotOpError::Limit(format!(
                "round::text copy exceeds {} bytes",
                inner.limits.max_text_copy_bytes
            )));
        }
        let next_copied = inner
            .copied_bytes
            .checked_add(len)
            .ok_or_else(|| SnapshotOpError::Limit("round::text cumulative copy overflow".into()))?;
        if next_copied > inner.limits.max_total_copied_bytes {
            return Err(SnapshotOpError::Limit(format!(
                "round::text cumulative copied bytes exceed {}",
                inner.limits.max_total_copied_bytes
            )));
        }
        let slice = entry.text[start..end].to_owned();
        inner.copied_bytes = next_copied;
        Ok(slice)
    }

    pub(crate) fn patch(
        &self,
        scope: &RoundScope,
        edits: Vec<RoundPatch>,
    ) -> Result<RoundPatchOutcome, SnapshotOpError> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.verify_scope(scope)?;
        if edits.len() > inner.limits.max_patches_per_batch {
            return Err(SnapshotOpError::Limit(format!(
                "round::patch batch exceeds {} edits",
                inner.limits.max_patches_per_batch
            )));
        }
        let next_total_patches = inner
            .total_patches
            .checked_add(edits.len())
            .ok_or_else(|| SnapshotOpError::Limit("patch count overflow".into()))?;
        if next_total_patches > inner.limits.max_total_patches {
            return Err(SnapshotOpError::Limit(format!(
                "round::patch total edits exceed {}",
                inner.limits.max_total_patches
            )));
        }
        if edits.is_empty() {
            return Ok(RoundPatchOutcome {
                revision: inner.revision,
                applied: 0,
            });
        }

        // Validate every span and total budget atomically before modifying any field.
        let mut by_field: HashMap<String, Vec<RoundPatch>> = HashMap::new();
        let mut delta_bytes: isize = 0;
        for edit in &edits {
            let entry = inner.fields.get(&edit.field).ok_or_else(|| {
                SnapshotOpError::InvalidArgument(format!("unknown round field `{}`", edit.field))
            })?;
            if edit.start > edit.end || edit.end > entry.text.len() {
                return Err(SnapshotOpError::InvalidArgument(
                    "round::patch span is out of range".into(),
                ));
            }
            if !entry.text.is_char_boundary(edit.start) || !entry.text.is_char_boundary(edit.end) {
                return Err(SnapshotOpError::InvalidArgument(
                    "round::patch span splits a UTF-8 codepoint".into(),
                ));
            }
            let removed = isize::try_from(edit.end - edit.start)
                .map_err(|_| SnapshotOpError::Limit("patch span size overflow".into()))?;
            let inserted = isize::try_from(edit.replacement.len())
                .map_err(|_| SnapshotOpError::Limit("patch replacement size overflow".into()))?;
            delta_bytes = delta_bytes
                .checked_add(inserted - removed)
                .ok_or_else(|| SnapshotOpError::Limit("patch net byte growth overflow".into()))?;
            by_field
                .entry(edit.field.clone())
                .or_default()
                .push(edit.clone());
        }

        for (field, group) in &mut by_field {
            group.sort_by_key(|edit| (edit.start, edit.end));
            for pair in group.windows(2) {
                let prev = &pair[0];
                let next = &pair[1];
                let duplicate_insert =
                    prev.start == prev.end && next.start == next.end && prev.start == next.start;
                if prev.end > next.start || duplicate_insert {
                    return Err(SnapshotOpError::InvalidArgument(format!(
                        "overlapping or conflicting patch spans in field `{field}`"
                    )));
                }
            }
        }

        let new_total_bytes = checked_snapshot_size(
            inner.total_bytes,
            inner.initial_total_bytes,
            delta_bytes,
            &inner.limits,
            "round::patch",
        )?;

        let patterns = inner.streaming_patterns.clone();
        for (field_name, group) in by_field {
            let earliest_edit = group[0].start;
            let entry = inner
                .fields
                .get_mut(&field_name)
                .expect("field existence validated above");
            let mut rebuilt = String::with_capacity(entry.text.len());
            let mut cursor = 0usize;
            let mut span_batch = Vec::with_capacity(group.len());
            for edit in &group {
                rebuilt.push_str(&entry.text[cursor..edit.start]);
                rebuilt.push_str(&edit.replacement);
                span_batch.push((edit.start, edit.end, edit.replacement.clone()));
                cursor = edit.end;
            }
            rebuilt.push_str(&entry.text[cursor..]);
            entry.edits.push(span_batch);
            entry.text = rebuilt;
            for (check_id, scanner) in &mut entry.scanners {
                if let Some(pattern) = patterns.get(check_id) {
                    scanner.invalidate_from_and_rescan(pattern, earliest_edit, &entry.text);
                }
            }
        }

        inner.total_bytes = new_total_bytes;
        inner.total_patches = next_total_patches;
        inner.revision = inner
            .revision
            .checked_add(1)
            .ok_or_else(|| SnapshotOpError::Limit("round snapshot revision overflow".into()))?;

        Ok(RoundPatchOutcome {
            revision: inner.revision,
            applied: edits.len(),
        })
    }

    /// Scan active snapshot fields with `vault_engine`, validate all byte/growth/revision bounds
    /// before mutating `VaultSecretStore`, atomically intern all matches in one sealed batch,
    /// and update fields, `total_patches`, `revision`, and streaming scanners in-place.
    pub(crate) fn mask_fields_in_place(
        &self,
        scope: &RoundScope,
        state: &crate::State,
        rules: &[crate::runtime::vault_engine::VaultRule],
    ) -> Result<RoundMaskOutcome, SnapshotOpError> {
        use crate::runtime::vault_engine::{plan_masks, render_masked_text};

        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.verify_scope(scope)?;
        if rules.is_empty() {
            return Ok(RoundMaskOutcome {
                revision: inner.revision,
                changed_fields: 0,
                masked_count: 0,
                findings: Vec::new(),
            });
        }
        let map_vault_err = |err: Error| match err {
            Error::Limit(limit) => SnapshotOpError::Limit(limit.safe_message().into()),
            other => SnapshotOpError::InvalidArgument(other.to_string()),
        };

        // Phase 1: Plan all matches across every field with zero Vault mutation.
        let mut planned = Vec::new();
        let mut total_masked = 0usize;
        let mut all_findings = Vec::new();
        let mut raw_slices: Vec<(String, Vec<u8>)> = Vec::new();
        for (field_name, entry) in &inner.fields {
            let (matches, findings) = plan_masks(&entry.text, rules).map_err(map_vault_err)?;
            if matches.is_empty() {
                continue;
            }
            for m in &matches {
                raw_slices.push((
                    m.kind.clone(),
                    entry.text.as_bytes()[m.start..m.end].to_vec(),
                ));
            }
            total_masked = total_masked.saturating_add(findings.len());
            all_findings.extend(findings.clone());
            planned.push((field_name.clone(), matches, findings));
        }
        if planned.is_empty() {
            return Ok(RoundMaskOutcome {
                revision: inner.revision,
                changed_fields: 0,
                masked_count: 0,
                findings: Vec::new(),
            });
        }

        // Phase 2: Reserve next revision and pre-flight Vault interning atomically (one seal).
        let next_revision = inner
            .revision
            .checked_add(1)
            .ok_or_else(|| SnapshotOpError::Limit("round snapshot revision overflow".into()))?;
        let batch_refs: Vec<(&str, &[u8])> = raw_slices
            .iter()
            .map(|(kind, bytes)| (kind.as_str(), bytes.as_slice()))
            .collect();
        let current_total_bytes = inner.total_bytes;
        let initial_total_bytes = inner.initial_total_bytes;
        let limits = inner.limits;
        let (updates, new_total_bytes) = state
            .try_intern_vault_secrets_batch(&batch_refs, |interned| {
                let mut updates = Vec::with_capacity(planned.len());
                let mut delta_bytes: isize = 0;
                let mut cursor = 0usize;
                for (field_name, matches, findings) in &planned {
                    let count = matches.len();
                    let slice = &interned[cursor..cursor + count];
                    cursor += count;
                    let entry = inner
                        .fields
                        .get(field_name)
                        .expect("field existence checked above");
                    let new_text = render_masked_text(&entry.text, matches, slice);
                    let span_batch: Vec<(usize, usize, String)> = matches
                        .iter()
                        .zip(slice.iter())
                        .map(|(m, (slot_id, _, _))| {
                            (m.start, m.end, format!("{{{{secret:{slot_id}}}}}"))
                        })
                        .collect();
                    let old_len = isize::try_from(entry.text.len()).map_err(|_| {
                        SnapshotOpError::Limit("snapshot field size overflow".into())
                    })?;
                    let new_len = isize::try_from(new_text.len()).map_err(|_| {
                        SnapshotOpError::Limit("snapshot field size overflow".into())
                    })?;
                    delta_bytes = delta_bytes.checked_add(new_len - old_len).ok_or_else(|| {
                        SnapshotOpError::Limit("snapshot byte growth overflow".into())
                    })?;
                    updates.push((field_name.clone(), new_text, findings.clone(), span_batch));
                }
                let new_total_bytes = checked_snapshot_size(
                    current_total_bytes,
                    initial_total_bytes,
                    delta_bytes,
                    &limits,
                    "vault::mask_snapshot",
                )?;
                Ok((updates, new_total_bytes))
            })
            .map_err(map_vault_err)??;

        let patterns = inner.streaming_patterns.clone();
        let changed_fields = updates.len();
        for (field_name, new_text, findings, span_batch) in updates {
            let earliest = findings.iter().map(|f| f.start).min().unwrap_or(0);
            if let Some(entry) = inner.fields.get_mut(&field_name) {
                entry.edits.push(span_batch);
                entry.text = new_text;
                for (check_id, scanner) in &mut entry.scanners {
                    if let Some(pattern) = patterns.get(check_id) {
                        scanner.invalidate_from_and_rescan(pattern, earliest, &entry.text);
                    }
                }
            }
        }
        inner.total_bytes = new_total_bytes;
        // Increment total_patches so apply_to_{content,response}_if_changed commits masked fields.
        inner.total_patches = inner.total_patches.saturating_add(changed_fields);
        inner.revision = next_revision;
        Ok(RoundMaskOutcome {
            revision: inner.revision,
            changed_fields,
            masked_count: total_masked,
            findings: all_findings,
        })
    }

    /// Append streamed bytes to an existing field, advancing revision and updating scans.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn append_chunk(
        &self,
        scope: &RoundScope,
        field: &str,
        chunk: &str,
    ) -> Result<u64, SnapshotOpError> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.verify_scope(scope)?;
        let next_total = inner
            .total_bytes
            .checked_add(chunk.len())
            .ok_or_else(|| SnapshotOpError::Limit("snapshot total byte overflow".into()))?;
        if next_total > inner.limits.max_total_snapshot_bytes {
            return Err(SnapshotOpError::Limit(format!(
                "round snapshot total size {next_total} exceeds limit {}",
                inner.limits.max_total_snapshot_bytes
            )));
        }
        let patterns = inner.streaming_patterns.clone();
        let entry = inner.fields.get_mut(field).ok_or_else(|| {
            SnapshotOpError::InvalidArgument(format!("unknown round field `{field}`"))
        })?;
        entry.text.push_str(chunk);
        for (check_id, scanner) in &mut entry.scanners {
            if let Some(pattern) = patterns.get(check_id) {
                scanner.scan_available(pattern, &entry.text, false);
            }
        }
        inner.total_bytes = next_total;
        inner.revision = inner
            .revision
            .checked_add(1)
            .ok_or_else(|| SnapshotOpError::Limit("round snapshot revision overflow".into()))?;
        Ok(inner.revision)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn register_streaming_check(
        &self,
        check_id: &str,
        pattern: &str,
    ) -> Result<(), SnapshotOpError> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.revoked {
            return Err(SnapshotOpError::Unavailable(
                "round snapshot access has expired".into(),
            ));
        }
        let compiled = StreamingPattern::compile(pattern, &inner.limits)?;
        for entry in inner.fields.values_mut() {
            let mut scanner = StreamingFieldScanner::new();
            scanner.scan_available(&compiled, &entry.text, false);
            entry.scanners.insert(check_id.to_owned(), scanner);
        }
        inner
            .streaming_patterns
            .insert(check_id.to_owned(), compiled);
        Ok(())
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn finish_streaming_checks(&self) -> Result<(), SnapshotOpError> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.revoked {
            return Err(SnapshotOpError::Unavailable(
                "round snapshot access has expired".into(),
            ));
        }
        let patterns = inner.streaming_patterns.clone();
        for entry in inner.fields.values_mut() {
            for (check_id, scanner) in &mut entry.scanners {
                if let Some(pattern) = patterns.get(check_id) {
                    scanner.scan_available(pattern, &entry.text, true);
                }
            }
        }
        Ok(())
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn releasable_prefix(&self, field: &str) -> Result<usize, SnapshotOpError> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.revoked {
            return Err(SnapshotOpError::Unavailable(
                "round snapshot access has expired".into(),
            ));
        }
        let entry = inner.fields.get(field).ok_or_else(|| {
            SnapshotOpError::InvalidArgument(format!("unknown round field `{field}`"))
        })?;
        if entry.scanners.is_empty() {
            return Ok(entry.text.len());
        }
        Ok(entry
            .scanners
            .values()
            .map(StreamingFieldScanner::releasable_prefix)
            .min()
            .unwrap_or(entry.text.len()))
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn streaming_matches(
        &self,
        check_id: &str,
        field: &str,
    ) -> Result<Vec<StreamingMatch>, SnapshotOpError> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.revoked {
            return Err(SnapshotOpError::Unavailable(
                "round snapshot access has expired".into(),
            ));
        }
        let entry = inner.fields.get(field).ok_or_else(|| {
            SnapshotOpError::InvalidArgument(format!("unknown round field `{field}`"))
        })?;
        let scanner = entry.scanners.get(check_id).ok_or_else(|| {
            SnapshotOpError::InvalidArgument(format!("unknown streaming check `{check_id}`"))
        })?;
        Ok(scanner.matches().to_vec())
    }

    /// Zero-copy fast path returning `None` when the Round hook applied zero patches.
    pub(crate) fn apply_to_content_if_changed(
        &self,
        base: &Content,
    ) -> Result<Option<Content>, Error> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.revoked {
            return Err(Error::config(
                "round snapshot expired before content commit",
            ));
        }
        if inner.identity.edge != RoundEdge::BeforeRound {
            return Err(Error::config(
                "content commit requires before-round snapshot",
            ));
        }
        if inner.total_patches == 0 {
            return Ok(None);
        }
        drop(inner);
        self.apply_to_content(base).map(Some)
    }

    /// Zero-copy fast path returning `None` when the Round hook applied zero patches.
    pub(crate) fn apply_to_response_if_changed(
        &self,
        base: &Response,
    ) -> Result<Option<Response>, Error> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.revoked {
            return Err(Error::config(
                "round snapshot expired before response commit",
            ));
        }
        if inner.identity.edge != RoundEdge::AfterRound {
            return Err(Error::config(
                "response commit requires after-round snapshot",
            ));
        }
        if inner.total_patches == 0 {
            return Ok(None);
        }
        drop(inner);
        self.apply_to_response(base).map(Some)
    }

    /// Project validated editable text changes back onto a cloned `Content`.
    /// Protected protocol metadata (`system`, `tools`, `StateFrame`, `tool_calls`, etc.) stay unchanged.
    pub(crate) fn apply_to_content(&self, base: &Content) -> Result<Content, Error> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.revoked {
            return Err(Error::config(
                "round snapshot expired before content commit",
            ));
        }
        if inner.identity.edge != RoundEdge::BeforeRound {
            return Err(Error::config(
                "content commit requires before-round snapshot",
            ));
        }
        let mut next = base.clone();
        for (item_idx, item) in next.items.iter_mut().enumerate() {
            match item {
                ContentItem::State(_) => {}
                ContentItem::User { parts, .. } => {
                    for (part_idx, part) in parts.iter_mut().enumerate() {
                        if let InputPart::Text { text } = part {
                            let name = format!("items[{item_idx}].parts[{part_idx}].text");
                            let updated = inner.fields.get(&name).ok_or_else(|| {
                                Error::config("round snapshot missing user text field")
                            })?;
                            *text = updated.text.clone();
                        }
                    }
                }
                ContentItem::Assistant {
                    content: text,
                    provider_metadata,
                    ..
                } => {
                    let name = format!("items[{item_idx}].content");
                    let updated = inner.fields.get(&name).ok_or_else(|| {
                        Error::config("round snapshot missing assistant text field")
                    })?;
                    if *text != updated.text {
                        *text = updated.text.clone();
                        if let Some(metadata) = provider_metadata.as_mut() {
                            for batch in &updated.edits {
                                crate::runtime::vault_projection::rewrite_assistant_text_runs(
                                    metadata, batch,
                                );
                            }
                        }
                    }
                }
                ContentItem::Tool {
                    content: text,
                    parts,
                    ..
                } => {
                    let name = format!("items[{item_idx}].content");
                    let updated = inner.fields.get(&name).ok_or_else(|| {
                        Error::config("round snapshot missing tool content field")
                    })?;
                    *text = updated.text.clone();
                    for (part_idx, part) in parts.iter_mut().enumerate() {
                        if let InputPart::Text { text } = part {
                            let name = format!("items[{item_idx}].parts[{part_idx}].text");
                            let updated = inner.fields.get(&name).ok_or_else(|| {
                                Error::config("round snapshot missing tool part text field")
                            })?;
                            *text = updated.text.clone();
                        }
                    }
                }
            }
        }
        microcrab_generate_transport::render_ast(&next)?;
        if inner.limits.max_total_snapshot_bytes > 0 {
            let measured = crate::context::ContextMeasurement::for_content(&next)?.bytes;
            crate::budget::check(
                crate::budget::LimitKind::ContextBytes,
                measured,
                inner.limits.max_total_snapshot_bytes,
            )?;
        }
        Ok(next)
    }

    /// Project validated editable text changes back onto a cloned `Response`.
    /// Protected fields (`tool_calls[].id`, `tool_calls[].name`, `usage`, `provider_metadata`) stay untouched.
    pub(crate) fn apply_to_response(&self, base: &Response) -> Result<Response, Error> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.revoked {
            return Err(Error::config(
                "round snapshot expired before response commit",
            ));
        }
        if inner.identity.edge != RoundEdge::AfterRound {
            return Err(Error::config(
                "response commit requires after-round snapshot",
            ));
        }
        let mut next = base.clone();
        let main = inner
            .fields
            .get("response.content")
            .ok_or_else(|| Error::config("round snapshot missing response.content"))?;
        if next.content != main.text {
            next.content = main.text.clone();
            if let Some(metadata) = next.provider_metadata.as_mut() {
                for batch in &main.edits {
                    crate::runtime::vault_projection::rewrite_assistant_text_runs(metadata, batch);
                }
            }
        }
        for (idx, call) in next.tool_calls.iter_mut().enumerate() {
            let prefix = format!("tool_calls[{idx}].arguments");
            write_json_strings(&prefix, &mut call.arguments, &inner.fields)?;
        }
        Ok(next)
    }
}

impl SnapshotInner {
    fn verify_scope(&self, scope: &RoundScope) -> Result<(), SnapshotOpError> {
        if self.revoked {
            return Err(SnapshotOpError::Unavailable(
                "round snapshot access has expired".into(),
            ));
        }
        if scope.session_id != self.identity.session_id
            || scope.epoch_id != self.identity.epoch_id
            || scope.turn_id != self.identity.turn_id
            || scope.round_id != self.identity.round_id
            || scope.edge != self.identity.edge
        {
            return Err(SnapshotOpError::InvalidArgument(
                "round snapshot scope mismatch".into(),
            ));
        }
        if scope.revision != self.revision {
            return Err(SnapshotOpError::InvalidArgument(format!(
                "stale round snapshot revision {} (current {})",
                scope.revision, self.revision
            )));
        }
        Ok(())
    }
}

fn checked_snapshot_size(
    current: usize,
    initial: usize,
    delta: isize,
    limits: &RoundSnapshotLimits,
    op: &str,
) -> Result<usize, SnapshotOpError> {
    let new_total_isize = isize::try_from(current)
        .ok()
        .and_then(|cur| cur.checked_add(delta))
        .filter(|&val| val >= 0)
        .ok_or_else(|| SnapshotOpError::Limit("snapshot total byte overflow".into()))?;
    let new_total_bytes = usize::try_from(new_total_isize)
        .map_err(|_| SnapshotOpError::Limit("snapshot total byte overflow".into()))?;
    if new_total_bytes > limits.max_total_snapshot_bytes {
        return Err(SnapshotOpError::Limit(format!(
            "round snapshot total size {new_total_bytes} exceeds limit {}",
            limits.max_total_snapshot_bytes
        )));
    }
    let net_growth = new_total_bytes.saturating_sub(initial);
    if net_growth > limits.max_output_growth_bytes {
        return Err(SnapshotOpError::Limit(format!(
            "{op} output growth {net_growth} exceeds limit {}",
            limits.max_output_growth_bytes
        )));
    }
    Ok(new_total_bytes)
}

use crate::runtime::tool::injection::escape_pointer as escape_pointer_segment;

fn collect_json_strings(
    prefix: &str,
    value: &Value,
    fields: &mut BTreeMap<String, FieldState>,
    total_bytes: &mut usize,
) -> Result<(), Error> {
    match value {
        Value::String(text) => {
            *total_bytes = total_bytes
                .checked_add(text.len())
                .ok_or_else(|| reject(LimitKind::Arithmetic, "snapshot byte overflow"))?;
            fields.insert(prefix.to_owned(), FieldState::new(text.clone()));
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                collect_json_strings(&format!("{prefix}/{idx}"), item, fields, total_bytes)?;
            }
        }
        Value::Object(map) => {
            for (key, val) in map {
                let seg = escape_pointer_segment(key);
                collect_json_strings(&format!("{prefix}/{seg}"), val, fields, total_bytes)?;
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
    Ok(())
}

fn write_json_strings(
    prefix: &str,
    value: &mut Value,
    fields: &BTreeMap<String, FieldState>,
) -> Result<(), Error> {
    match value {
        Value::String(text) => {
            let updated = fields
                .get(prefix)
                .ok_or_else(|| Error::config("round snapshot missing tool argument text field"))?;
            *text = updated.text.clone();
        }
        Value::Array(items) => {
            for (idx, item) in items.iter_mut().enumerate() {
                write_json_strings(&format!("{prefix}/{idx}"), item, fields)?;
            }
        }
        Value::Object(map) => {
            for (key, val) in map.iter_mut() {
                let seg = escape_pointer_segment(key);
                write_json_strings(&format!("{prefix}/{seg}"), val, fields)?;
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
    Ok(())
}
