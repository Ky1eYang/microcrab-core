//! Immutable v6 checkpoint headers and incremental replay within an epoch.
#[cfg(test)]
mod tests;

#[cfg(test)]
use super::ancestry::MAX_NODES;
use super::ancestry::VerifiedNode;
use super::{
    CreatorEnvelope, JournalCursor, RestorePoint, canonical_bytes, content_hash, valid_hash,
};
use crate::directory::ModelSelection;
use microcrab_session::context::{CompactionMarker, ContextSnapshot};
use microcrab_session::runtime::journal::AgentMutationRecord;
use microcrab_session::{Error, NavigationBoundary, Recover};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const VERSION: u32 = 6;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Checkpoint {
    version: u32,
    parent: Option<String>,
    checkpoint: Header,
    payload: Payload,
    replay: Replay,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Replay {
    nodes: usize,
    payload_bytes: usize,
}

impl Replay {
    fn extend(previous: Option<Self>, payload_bytes: usize) -> Result<Self, Error> {
        let previous = previous.unwrap_or(Self {
            nodes: 0,
            payload_bytes: 0,
        });
        Ok(Self {
            nodes: previous.nodes.checked_add(1).ok_or_else(replay_overflow)?,
            payload_bytes: previous
                .payload_bytes
                .checked_add(payload_bytes)
                .ok_or_else(replay_overflow)?,
        })
    }
}

const SKIP_BASELINE_INTERVAL: usize = 64;

fn replay_overflow() -> Error {
    Error::Limit(microcrab_session::LimitError::new(microcrab_session::LimitKind::Arithmetic)
        .with_label("Journal replay counter overflow"))
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    session_id: String,
    epoch: u64,
    request_head: Option<String>,
    model_selection: Option<ModelSelection>,
    route_witness: Option<String>,
    navigation_boundary: Option<NavigationBoundary>,
    undo_baseline: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    mutation_count: usize,
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Payload {
    EpochBaseline { digest: String },
    SessionPatch { digest: String },
    SkipBaseline { digest: String },
}

impl Payload {
    fn digest(&self) -> &str {
        match self {
            Self::EpochBaseline { digest }
            | Self::SessionPatch { digest }
            | Self::SkipBaseline { digest } => digest,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SkipBaselinePayload {
    version: u32,
    recover: Recover,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    agent_mutations: Vec<AgentMutationRecord>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Patch {
    version: u32,
    session_changes: Option<Change>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    agent_mutations: Vec<AgentMutationRecord>,
}

/// Map changes have explicit deletion, including when a field could hold null.
/// An ordered array change retains the witnessed prefix and suffix.
#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Change {
    Replace {
        value: Value,
    },
    Object {
        set: BTreeMap<String, Change>,
        remove: Vec<String>,
    },
    Array {
        length: usize,
        start: usize,
        delete: usize,
        insert: Vec<Value>,
    },
}

impl Change {
    fn between(before: &Value, after: &Value) -> Option<Self> {
        if before == after {
            return None;
        }
        Some(match (before, after) {
            (Value::Object(before), Value::Object(after)) => {
                let remove = before
                    .keys()
                    .filter(|key| !after.contains_key(*key))
                    .cloned()
                    .collect();
                let set = after
                    .iter()
                    .filter_map(|(key, value)| {
                        let change = match before.get(key) {
                            Some(old) => Self::between(old, value),
                            None => Some(Self::Replace {
                                value: value.clone(),
                            }),
                        }?;
                        Some((key.clone(), change))
                    })
                    .collect();
                Self::Object { set, remove }
            }
            (Value::Array(before), Value::Array(after)) => {
                let start = before.iter().zip(after).take_while(|(a, b)| a == b).count();
                let suffix = before[start..]
                    .iter()
                    .rev()
                    .zip(after[start..].iter().rev())
                    .take_while(|(a, b)| a == b)
                    .count();
                Self::Array {
                    length: before.len(),
                    start,
                    delete: before.len() - start - suffix,
                    insert: after[start..after.len() - suffix].to_vec(),
                }
            }
            _ => Self::Replace {
                value: after.clone(),
            },
        })
    }

    fn apply(self, target: &mut Value) -> Result<(), Error> {
        match self {
            Self::Replace { value } => *target = value,
            Self::Object { set, remove } => {
                let target = target.as_object_mut().ok_or_else(patch_conflict)?;
                for key in remove {
                    if set.contains_key(&key) || target.remove(&key).is_none() {
                        return Err(patch_conflict());
                    }
                }
                for (key, change) in set {
                    match change {
                        Self::Replace { value } => {
                            target.insert(key, value);
                        }
                        modify => modify.apply(target.get_mut(&key).ok_or_else(patch_conflict)?)?,
                    }
                }
            }
            Self::Array {
                length,
                start,
                delete,
                insert,
            } => {
                let target = target.as_array_mut().ok_or_else(patch_conflict)?;
                let end = start.checked_add(delete).ok_or_else(patch_conflict)?;
                if length != target.len() || end > length {
                    return Err(patch_conflict());
                }
                target.splice(start..end, insert);
            }
        }
        Ok(())
    }
}

fn patch_conflict() -> Error {
    Error::protocol("journal patch differs from its verified parent")
}

impl Checkpoint {
    #[cfg(test)]
    pub(super) fn encode(
        parent: Option<(&JournalCursor, &CreatorEnvelope, Replay)>,
        next: &CreatorEnvelope,
    ) -> Result<(Self, Vec<u8>), Error> {
        Self::encode_with_mutations(parent, next, Vec::new())
    }

    pub(super) fn encode_with_mutations(
        parent: Option<(&JournalCursor, &CreatorEnvelope, Replay)>,
        next: &CreatorEnvelope,
        agent_mutations: Vec<AgentMutationRecord>,
    ) -> Result<(Self, Vec<u8>), Error> {
        for mutation in &agent_mutations {
            mutation.validate()?;
        }
        let mutation_count = agent_mutations.len();
        let epoch = next.recover.state.epoch_id;
        enum PayloadKind {
            Epoch,
            Skip,
            Patch,
        }
        let (kind, bytes, base_replay) = if let Some((parent, previous, parent_replay)) = parent
            && parent.epoch == epoch
        {
            if parent_replay.nodes >= SKIP_BASELINE_INTERVAL {
                let skip = SkipBaselinePayload {
                    version: 1,
                    recover: next.recover.clone(),
                    agent_mutations,
                };
                (PayloadKind::Skip, canonical_bytes(&skip)?, None)
            } else {
                let previous = serde_json::to_value(&previous.recover)?;
                let next = serde_json::to_value(&next.recover)?;
                let patch = Patch {
                    version: 1,
                    session_changes: Change::between(&previous, &next),
                    agent_mutations,
                };
                (PayloadKind::Patch, canonical_bytes(&patch)?, Some(parent_replay))
            }
        } else {
            if !agent_mutations.is_empty() {
                return Err(Error::protocol(
                    "journal epoch baseline cannot carry agent mutations",
                ));
            }
            (PayloadKind::Epoch, canonical_bytes(&next.recover)?, None)
        };
        let replay = Replay::extend(base_replay, bytes.len())?;
        let digest = digest(&bytes);
        let payload = match kind {
            PayloadKind::Epoch => Payload::EpochBaseline { digest },
            PayloadKind::Skip => Payload::SkipBaseline { digest },
            PayloadKind::Patch => Payload::SessionPatch { digest },
        };
        Ok((
            Self {
                version: VERSION,
                parent: parent.map(|(cursor, _, _)| cursor.checkpoint_id.clone()),
                checkpoint: Header {
                    session_id: next.session_id.clone(),
                    epoch,
                    request_head: next.request_head.clone(),
                    model_selection: next.model_selection.clone(),
                    route_witness: next.route_witness.clone(),
                    navigation_boundary: next.navigation_boundary,
                    undo_baseline: content_hash(&UndoBaseline::from(&next.recover.context))?,
                    mutation_count,
                },
                payload,
                replay,
            },
            bytes,
        ))
    }

    pub(super) fn id(&self) -> Result<String, Error> {
        content_hash(self)
    }

    pub(super) fn cursor(&self, id: String) -> JournalCursor {
        JournalCursor {
            session_id: self.checkpoint.session_id.clone(),
            checkpoint_id: id,
            epoch: self.checkpoint.epoch,
        }
    }

    pub(super) fn replay(&self) -> Replay {
        self.replay
    }

    pub(super) fn parent(&self) -> Option<&String> {
        self.parent.as_ref()
    }

    pub(super) fn verify_payload(&self, bytes: &[u8]) -> Result<(), Error> {
        if digest(bytes) != self.payload.digest() {
            return Err(Error::protocol("journal recovery payload hash mismatch"));
        }
        Ok(())
    }

    pub(super) fn payload_digest(&self) -> &str {
        self.payload.digest()
    }

    pub(super) fn decode(bytes: &[u8], id: &str, session: &str) -> Result<Self, Error> {
        if digest(bytes) != id {
            return Err(Error::protocol("journal checkpoint content hash mismatch"));
        }
        // A v5 node could include hundreds of chunk references in its header.
        // Keep the format-specific diagnostic before strict decoding.
        #[derive(Deserialize)]
        struct Format {
            version: Option<u64>,
        }
        let Format { version } = serde_json::from_slice(bytes)?;
        if version != Some(u64::from(VERSION)) {
            return Err(unsupported_format(version));
        }
        let node: Self = serde_json::from_slice(bytes)?;
        if node.checkpoint.session_id != session
            || session.trim().is_empty()
            || session.len() > 1024
        {
            return Err(Error::protocol(
                "journal checkpoint Session identity mismatch",
            ));
        }
        for identity in [
            node.parent.as_deref(),
            node.checkpoint.request_head.as_deref(),
            node.checkpoint.route_witness.as_deref(),
            Some(node.checkpoint.undo_baseline.as_str()),
            Some(node.payload.digest()),
        ]
        .into_iter()
        .flatten()
        {
            valid_hash(identity)?;
        }
        if matches!(node.payload, Payload::SessionPatch { .. }) && node.parent.is_none() {
            return Err(patch_conflict());
        }
        if matches!(node.payload, Payload::EpochBaseline { .. })
            && node.checkpoint.mutation_count != 0
        {
            return Err(patch_conflict());
        }
        Ok(node)
    }

    pub(super) fn metadata(self, id: &str) -> (VerifiedNode, Option<NavigationBoundary>) {
        (
            VerifiedNode {
                id: id.to_owned(),
                parent: self.parent,
                epoch: self.checkpoint.epoch,
                request_head: self.checkpoint.request_head,
            },
            self.checkpoint.navigation_boundary,
        )
    }

    pub(super) fn input_boundary(self, source: &UndoBaseline) -> Result<InputBoundary, Error> {
        if self.checkpoint.navigation_boundary != Some(NavigationBoundary::Internal) {
            return Ok(InputBoundary::Inspect);
        }
        if self.checkpoint.undo_baseline != content_hash(source)? {
            return Err(Error::config("undo input crosses a compaction baseline"));
        }
        Ok(InputBoundary::Skip {
            parent: self.parent,
        })
    }
}

#[derive(Clone, Serialize)]
pub(super) struct UndoBaseline {
    baseline_generation: u64,
    compaction: Option<CompactionMarker>,
    retired_call_ids: BTreeSet<String>,
}

impl From<&ContextSnapshot> for UndoBaseline {
    fn from(source: &ContextSnapshot) -> Self {
        Self {
            baseline_generation: source.baseline_generation,
            compaction: source.compaction.clone(),
            retired_call_ids: source.retired_call_ids.clone(),
        }
    }
}

pub(super) enum InputBoundary {
    Inspect,
    Skip { parent: Option<String> },
}

pub(super) fn navigation_metadata(
    bytes: &[u8],
    id: &str,
    session: &str,
) -> Result<(VerifiedNode, Option<NavigationBoundary>), Error> {
    Ok(Checkpoint::decode(bytes, id, session)?.metadata(id))
}

pub(super) fn verify_node_metadata(
    bytes: &[u8],
    id: &str,
    session: &str,
) -> Result<VerifiedNode, Error> {
    navigation_metadata(bytes, id, session).map(|(metadata, _)| metadata)
}

pub(super) fn unsupported_format(version: Option<u64>) -> Error {
    match version {
        Some(5) => Error::config(super::UNSUPPORTED_V5_FORMAT),
        Some(4) => Error::config("journal v4 is unsupported; this version requires v6"),
        _ => Error::config_with_private(
            "unsupported journal checkpoint format; this version requires v6",
            format!("stored checkpoint format is {version:?}"),
        ),
    }
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub(super) fn restore(
    id: &str,
    session: &str,
    limit: usize,
    mut load_node: impl FnMut(&str, usize) -> Result<Vec<u8>, Error>,
    mut load_payload: impl FnMut(&str, usize) -> Result<Vec<u8>, Error>,
) -> Result<RestorePoint, Error> {
    let mut read_node = |id: &str| {
        valid_hash(id)?;
        // Decode reports the version of legacy headers before applying the v6
        // header bound. The backend still caps this individual read.
        let bytes = load_node(id, limit)?;
        Checkpoint::decode(&bytes, id, session)
    };
    let node = read_node(id)?;
    let mut pending: Vec<(String, usize, usize)> = Vec::new();
    let mut current = node.clone();
    let mut visited = std::collections::HashSet::from([id.to_owned()]);
    loop {
        if matches!(
            current.payload,
            Payload::EpochBaseline { .. } | Payload::SkipBaseline { .. }
        ) {
            let payload = load_payload(current.payload.digest(), limit)?;
            current.verify_payload(&payload)?;
            if current.replay.nodes != 1 || current.replay.payload_bytes != payload.len() {
                return Err(Error::protocol(
                    "journal epoch baseline replay evidence mismatch",
                ));
            }
            let mut value: Value = match &current.payload {
                Payload::EpochBaseline { .. } => serde_json::from_slice(&payload)?,
                Payload::SkipBaseline { .. } => {
                    let skip: SkipBaselinePayload = serde_json::from_slice(&payload)?;
                    if skip.version != 1
                        || skip.agent_mutations.len() != current.checkpoint.mutation_count
                    {
                        return Err(Error::protocol("journal skip baseline evidence mismatch"));
                    }
                    for mutation in &skip.agent_mutations {
                        mutation.validate()?;
                    }
                    serde_json::to_value(&skip.recover)?
                }
                Payload::SessionPatch { .. } => unreachable!(),
            };
            for (expected_digest, expected_count, expected_bytes) in pending.into_iter().rev() {
                let payload = load_payload(&expected_digest, limit)?;
                if payload.len() != expected_bytes || digest(&payload) != expected_digest {
                    return Err(Error::protocol("journal patch payload evidence mismatch"));
                }
                let Patch {
                    version,
                    session_changes,
                    agent_mutations,
                } = serde_json::from_slice(&payload)?;
                if version != 1 {
                    return Err(Error::protocol("unsupported journal patch version"));
                }
                if agent_mutations.len() != expected_count {
                    return Err(Error::protocol("journal patch mutation count mismatch"));
                }
                for mutation in &agent_mutations {
                    mutation.validate()?;
                }
                if let Some(change) = session_changes {
                    change.apply(&mut value)?;
                }
            }
            let recover: Recover = serde_json::from_value(value)?;
            if recover.state.epoch_id != node.checkpoint.epoch
                || content_hash(&UndoBaseline::from(&recover.context))?
                    != node.checkpoint.undo_baseline
            {
                return Err(Error::protocol(
                    "journal checkpoint recovery evidence mismatch",
                ));
            }
            let cursor = node.cursor(id.to_owned());
            let checkpoint = CreatorEnvelope {
                session_id: node.checkpoint.session_id,
                recover,
                request_head: node.checkpoint.request_head,
                model_selection: node.checkpoint.model_selection,
                route_witness: node.checkpoint.route_witness,
                navigation_boundary: node.checkpoint.navigation_boundary,
            };
            checkpoint.validate()?;
            return Ok(RestorePoint {
                cursor,
                parent: node.parent,
                checkpoint,
            });
        }
        let parent = current.parent.as_ref().ok_or_else(patch_conflict)?;
        if !visited.insert(parent.clone()) {
            return Err(Error::protocol("journal epoch replay contains a cycle"));
        }
        let parent = read_node(parent)?;
        let expected_bytes = current
            .replay
            .payload_bytes
            .checked_sub(parent.replay.payload_bytes)
            .filter(|&bytes| bytes > 0 && bytes <= limit)
            .ok_or_else(patch_conflict)?;
        if parent.replay.nodes.checked_add(1) != Some(current.replay.nodes) {
            return Err(Error::protocol(
                "journal epoch patch replay evidence mismatch",
            ));
        }
        if parent.checkpoint.epoch != node.checkpoint.epoch {
            return Err(Error::protocol("journal patch crossed an epoch boundary"));
        }
        pending.push((
            current.payload.digest().to_owned(),
            current.checkpoint.mutation_count,
            expected_bytes,
        ));
        current = parent;
    }
}

pub(super) fn collect_mutations(
    descendant_id: &str,
    ancestor_id: &str,
    session: &str,
    limit: usize,
    barriers: &BTreeSet<String>,
    mut load_node: impl FnMut(&str, usize) -> Result<Vec<u8>, Error>,
    mut load_payload: impl FnMut(&str, usize) -> Result<Vec<u8>, Error>,
) -> Result<(Vec<AgentMutationRecord>, bool), Error> {
    valid_hash(descendant_id)?;
    valid_hash(ancestor_id)?;
    if descendant_id == ancestor_id {
        return Ok((Vec::new(), false));
    }
    let mut chunks: Vec<Vec<AgentMutationRecord>> = Vec::new();
    let mut crosses_barrier = false;
    let mut current_id = descendant_id.to_owned();
    let mut seen = std::collections::HashSet::from([current_id.clone()]);
    loop {
        if barriers.contains(&current_id) {
            crosses_barrier = true;
        }
        let bytes = load_node(&current_id, limit)?;
        let node = Checkpoint::decode(&bytes, &current_id, session)?;
        if node.checkpoint.mutation_count > 0 {
            let payload = load_payload(node.payload.digest(), limit)?;
            node.verify_payload(&payload)?;
            match node.payload {
                Payload::SessionPatch { .. } => {
                    let patch: Patch = serde_json::from_slice(&payload)?;
                    if patch.version != 1 {
                        return Err(Error::protocol("unsupported journal patch version"));
                    }
                    if patch.agent_mutations.len() != node.checkpoint.mutation_count {
                        return Err(Error::protocol("journal patch mutation count mismatch"));
                    }
                    for mutation in &patch.agent_mutations {
                        mutation.validate()?;
                    }
                    if !patch.agent_mutations.is_empty() {
                        chunks.push(patch.agent_mutations);
                    }
                }
                Payload::SkipBaseline { .. } => {
                    let skip: SkipBaselinePayload = serde_json::from_slice(&payload)?;
                    if skip.version != 1
                        || skip.agent_mutations.len() != node.checkpoint.mutation_count
                    {
                        return Err(Error::protocol("journal skip baseline mutation mismatch"));
                    }
                    for mutation in &skip.agent_mutations {
                        mutation.validate()?;
                    }
                    if !skip.agent_mutations.is_empty() {
                        chunks.push(skip.agent_mutations);
                    }
                }
                Payload::EpochBaseline { .. } => {
                    return Err(patch_conflict());
                }
            }
        }
        let Some(parent) = node.parent else {
            return Err(Error::config(
                "history mutation target is not an ancestor of the selected head",
            ));
        };
        if parent == ancestor_id {
            let mut ordered = Vec::new();
            for chunk in chunks.into_iter().rev() {
                ordered.extend(chunk);
            }
            return Ok((ordered, crosses_barrier));
        }
        if !seen.insert(parent.clone()) {
            return Err(Error::protocol(
                "journal mutation collection contains a cycle",
            ));
        }
        current_id = parent;
    }
}

pub(super) fn crosses_barrier_headers(
    descendant_id: &str,
    ancestor_id: &str,
    session: &str,
    limit: usize,
    barriers: &BTreeSet<String>,
    mut load_node: impl FnMut(&str, usize) -> Result<Vec<u8>, Error>,
) -> Result<bool, Error> {
    if barriers.is_empty() || descendant_id == ancestor_id {
        return Ok(false);
    }
    valid_hash(descendant_id)?;
    valid_hash(ancestor_id)?;
    let mut current_id = descendant_id.to_owned();
    let mut seen = std::collections::HashSet::from([current_id.clone()]);
    loop {
        if barriers.contains(&current_id) {
            return Ok(true);
        }
        let bytes = load_node(&current_id, limit)?;
        let node = Checkpoint::decode(&bytes, &current_id, session)?;
        let Some(parent) = node.parent else {
            return Ok(false);
        };
        if parent == ancestor_id {
            return Ok(false);
        }
        if !seen.insert(parent.clone()) {
            return Err(Error::protocol(
                "journal barrier inspection contains a cycle",
            ));
        }
        current_id = parent;
    }
}

#[cfg(any(test, feature = "storage-file", feature = "storage-sqlite"))]
#[allow(dead_code)]
fn charge(_bytes: &[u8], _remaining: &mut usize) -> Result<(), Error> {
    Ok(())
}
