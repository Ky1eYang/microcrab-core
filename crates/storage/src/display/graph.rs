//! Reconstructed display identities. The append log remains the only authority.
use super::*;
use std::collections::BTreeMap;
mod import;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayBlock {
    pub block_id: String,
    pub parent_block_id: Option<String>,
    pub block_type: String,
    pub content_ref: String,
    pub sequence: u64,
    pub timestamp_ms: u64,
    pub attempt_id: String,
    pub stream_key: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayChunk {
    #[serde(flatten)]
    pub block: DisplayBlock,
    pub content_offset: u64,
    pub content_bytes: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DisplayHeadTransition {
    pub previous_block_id: Option<String>,
    pub selected_block_id: Option<String>,
}
#[derive(Clone, Debug, Serialize)]
pub struct DisplayGraph {
    pub blocks: BTreeMap<String, DisplayBlock>,
    pub selected_head: Option<String>,
    pub selection_known: bool,
    pub legacy_content_records: u64,
    pub projection_incomplete: bool,
    pub high_water: u64,
    pub checkpoints: BTreeMap<String, Option<String>>,
    pub attempt_parents: BTreeMap<String, Option<String>>,
    pub pending_selection: Option<serde_json::Value>,
    #[serde(skip)]
    origins: BTreeMap<String, DisplayScope>,
    #[serde(skip)]
    selection_intents: BTreeMap<String, serde_json::Value>,
    #[serde(skip)]
    unresolved_selection: bool,
    #[serde(skip)]
    scope: DisplayScope,
    #[serde(skip)]
    lengths: BTreeMap<String, u64>,
    #[serde(skip)]
    active: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct GraphMeta {
    pub sequence: u64,
    pub hash: String,
    pub selected_head: Option<String>,
    pub selection_known: bool,
    pub legacy_content_records: u64,
    pub projection_incomplete: bool,
    pub high_water: u64,
    pub unresolved_selection: bool,
    pub scope: DisplayScope,
    pub active: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct GraphDelta {
    pub meta: GraphMeta,
    pub upserted_blocks: Vec<(String, DisplayBlock, u64, Option<DisplayScope>)>,
    pub upserted_checkpoints: Vec<(String, Option<String>)>,
    pub upserted_attempt_parents: Vec<(String, Option<String>)>,
    pub upserted_selection_intents: Vec<(String, serde_json::Value)>,
    pub removed_selection_intents: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct DisplayGraphCheckpoint {
    pub sequence: u64,
    pub hash: String,
    pub blocks: BTreeMap<String, DisplayBlock>,
    pub selected_head: Option<String>,
    pub selection_known: bool,
    pub legacy_content_records: u64,
    pub projection_incomplete: bool,
    pub high_water: u64,
    pub checkpoints: BTreeMap<String, Option<String>>,
    pub attempt_parents: BTreeMap<String, Option<String>>,
    pub pending_selection: Option<serde_json::Value>,
    pub origins: BTreeMap<String, DisplayScope>,
    pub selection_intents: BTreeMap<String, serde_json::Value>,
    pub unresolved_selection: bool,
    pub scope: DisplayScope,
    pub lengths: BTreeMap<String, u64>,
    pub active: Option<String>,
}

impl DisplayGraph {
    pub fn empty(scope: DisplayScope) -> Self {
        Self {
            blocks: BTreeMap::new(),
            selected_head: None,
            selection_known: true,
            legacy_content_records: 0,
            projection_incomplete: false,
            high_water: 0,
            checkpoints: BTreeMap::new(),
            attempt_parents: BTreeMap::new(),
            pending_selection: None,
            origins: BTreeMap::new(),
            selection_intents: BTreeMap::new(),
            unresolved_selection: false,
            scope,
            lengths: BTreeMap::new(),
            active: None,
        }
    }
    pub fn content_bytes(&self, block_id: &str) -> Option<u64> {
        self.lengths.get(block_id).copied()
    }
    fn identity(&self, block: &DisplayBlock) -> Result<String, Error> {
        let bytes = serde_json::to_vec(&(
            "microcrab.display.block.v1",
            &self.scope,
            &block.parent_block_id,
            &block.block_type,
            &block.attempt_id,
            &block.stream_key,
            block.sequence,
        ))?;
        Ok(format!("{:x}", Sha256::digest(bytes)))
    }
    /// Only content producer phases allocate nodes; admission and model Context
    /// certificates never acquire implicit display placement authority.
    pub fn decorate(&self, record: &mut ArchiveRecord, timestamp_ms: u64) -> Result<(), Error> {
        if record.event.get("display_block").is_some() || record.event.get("display_head").is_some()
        {
            return Err(failure("display graph fields are recorder-owned"));
        }
        let Some((kind, stream, bytes)) = content(&record.event)? else {
            return Ok(());
        };
        let existing = self
            .active
            .as_ref()
            .and_then(|id| self.blocks.get(id))
            .filter(|b| {
                record.event["phase"] != "display_canonical"
                    && b.attempt_id == record.attempt_id
                    && b.stream_key == stream
                    && b.block_type == kind
                    && self.selected_head.as_ref() == Some(&b.block_id)
            });
        let block = match existing {
            Some(block) => block.clone(),
            None => {
                let mut block = DisplayBlock {
                    block_id: String::new(),
                    parent_block_id: self.selected_head.clone(),
                    block_type: kind,
                    content_ref: String::new(),
                    sequence: record.sequence,
                    timestamp_ms,
                    attempt_id: record.attempt_id.clone(),
                    stream_key: stream,
                };
                block.block_id = self.identity(&block)?;
                block.content_ref = format!("display:{}", block.block_id);
                record.event["display_head"] = serde_json::to_value(DisplayHeadTransition {
                    previous_block_id: self.selected_head.clone(),
                    selected_block_id: Some(block.block_id.clone()),
                })?;
                block
            }
        };
        let offset = self.lengths.get(&block.block_id).copied().unwrap_or(0);
        record.event["display_block"] = serde_json::to_value(DisplayChunk {
            block,
            content_offset: offset,
            content_bytes: bytes,
        })?;
        Ok(())
    }
    /// Validate without mutation before persistence; replay applies the same checks.
    pub fn validate(&self, record: &ArchiveRecord) -> Result<(), Error> {
        if self.high_water.checked_add(1) != Some(record.sequence) {
            return Err(failure("display graph sequence mismatch"));
        }
        if let Some(version) = record.event.get("display_graph_version") {
            if version.as_u64() != Some(1) {
                return Err(failure("unsupported display graph version"));
            }
            if content(&record.event)?.is_some() && record.event.get("display_block").is_none() {
                return Err(failure(
                    "graph-aware display content is missing its block certificate",
                ));
            }
        }
        let chunk: Option<DisplayChunk> = record
            .event
            .get("display_block")
            .cloned()
            .map(serde_json::from_value)
            .transpose()?;
        let transition: Option<DisplayHeadTransition> = record
            .event
            .get("display_head")
            .cloned()
            .map(serde_json::from_value)
            .transpose()?;
        if let Some(chunk) = &chunk {
            let block = &chunk.block;
            let Some((kind, stream, bytes)) = content(&record.event)? else {
                return Err(failure("display block has no content phase"));
            };
            if block.attempt_id != record.attempt_id
                || block.block_type != kind
                || block.stream_key != stream
                || chunk.content_bytes != bytes
                || block.block_id != self.identity(block)?
                || block.content_ref != format!("display:{}", block.block_id)
            {
                return Err(failure("display block identity/content mismatch"));
            }
            if let Some(existing) = self.blocks.get(&block.block_id) {
                if existing != block
                    || self.active.as_ref() != Some(&block.block_id)
                    || self.selected_head.as_ref() != Some(&block.block_id)
                    || transition.is_some()
                {
                    return Err(failure("display immutable block/segment mismatch"));
                }
            } else if block.sequence != record.sequence
                || block.parent_block_id != self.selected_head
                || block
                    .parent_block_id
                    .as_ref()
                    .is_some_and(|id| !self.blocks.contains_key(id))
                || transition
                    .as_ref()
                    .and_then(|t| t.selected_block_id.as_ref())
                    != Some(&block.block_id)
            {
                return Err(failure("display new block parent/head mismatch"));
            }
            let offset = self.lengths.get(&block.block_id).copied().unwrap_or(0);
            if chunk.content_offset != offset || offset.checked_add(bytes).is_none() {
                return Err(failure("display block content offset mismatch"));
            }
        }
        if let Some(transition) = &transition {
            if transition.previous_block_id != self.selected_head {
                return Err(failure("display selected head conflict"));
            }
            let new_node = chunk.as_ref().map(|c| &c.block.block_id);
            if transition
                .selected_block_id
                .as_ref()
                .is_some_and(|id| !self.blocks.contains_key(id) && Some(id) != new_node)
            {
                return Err(failure("display selected head references missing block"));
            }
            if chunk.is_none() && record.event["phase"] != "display_head_selected" {
                return Err(failure(
                    "display head transition has no selection certificate",
                ));
            }
        } else if record.event["phase"] == "display_head_selected" {
            return Err(failure("display selection certificate missing transition"));
        }
        if record.event["phase"] == "display_head_selected"
            && record.event["select_attempt_parent"] == true
        {
            let baseline = self
                .attempt_parents
                .get(&record.attempt_id)
                .ok_or_else(|| failure("display retry attempt has no recorded parent"))?;
            if transition.as_ref().map(|head| &head.selected_block_id) != Some(baseline) {
                return Err(failure("display retry parent certificate mismatch"));
            }
        }
        if matches!(
            record.event["phase"].as_str(),
            Some("selection_intent" | "selection_commit")
        ) && record.event.get("selected_head").is_some()
        {
            let selected: Option<String> =
                serde_json::from_value(record.event["selected_head"].clone())?;
            if selected != self.selected_head {
                return Err(failure("display navigation head certificate mismatch"));
            }
        }
        if record.event["phase"] == "display_head_selected"
            && let Some(known) = record.event.get("selected_head_known")
        {
            let known = known
                .as_bool()
                .ok_or_else(|| failure("display selection knowledge is not boolean"))?;
            if !known
                && transition
                    .as_ref()
                    .is_some_and(|head| head.selected_block_id.is_some())
            {
                return Err(failure("unknown display selection cannot certify a head"));
            }
        }
        if record.event["phase"] == "display_graph_import" {
            if chunk.is_some() || transition.is_some() {
                return Err(failure(
                    "display fork import contains conflicting graph fields",
                ));
            }
            self.validate_import(&record.event)?;
        }
        if record.event["phase"] == "started"
            && self.attempt_parents.contains_key(&record.attempt_id)
        {
            return Err(failure("display attempt start identity reused"));
        }
        if record.event["phase"] == "display_checkpoint" {
            let checkpoint = record.event["checkpoint_id"]
                .as_str()
                .filter(|id| !id.is_empty())
                .ok_or_else(|| failure("display checkpoint identity missing"))?;
            let selected: Option<String> =
                serde_json::from_value(record.event["selected_head"].clone())?;
            if selected != self.selected_head
                || self
                    .checkpoints
                    .get(checkpoint)
                    .is_some_and(|head| head != &selected)
            {
                return Err(failure("display checkpoint head conflict"));
            }
        }
        Ok(())
    }
    pub(super) fn plan_delta(
        &self,
        record: &ArchiveRecord,
        hash: String,
    ) -> Result<GraphDelta, Error> {
        self.validate(record)?;
        let mut projection_incomplete =
            self.projection_incomplete || (record.event["phase"] == "display_projection_unavailable");
        let mut legacy_content_records = self.legacy_content_records;
        let mut selected_head = self.selected_head.clone();
        let mut selection_known = self.selection_known;
        let mut unresolved_selection = self.unresolved_selection;
        let mut active = self.active.clone();
        let mut upserted_blocks = Vec::new();
        let mut upserted_checkpoints = Vec::new();
        let mut upserted_attempt_parents = Vec::new();
        let mut upserted_selection_intents = Vec::new();
        let mut removed_selection_intents = Vec::new();

        if record.event["phase"] == "display_graph_import" {
            self.plan_import(
                &record.event,
                &mut projection_incomplete,
                &mut legacy_content_records,
                &mut selected_head,
                &mut active,
                &mut upserted_blocks,
            )?;
        }
        match record.event["phase"].as_str() {
            Some("selection_intent") => {
                if self.selection_intents.contains_key(&record.attempt_id) {
                    unresolved_selection = true;
                }
                upserted_selection_intents
                    .push((record.attempt_id.clone(), record.event.clone()));
            }
            Some("selection_commit" | "selection_abort") => {
                if self.selection_intents.contains_key(&record.attempt_id) {
                    removed_selection_intents.push(record.attempt_id.clone());
                } else {
                    unresolved_selection = true;
                }
            }
            _ => {}
        }
        if record.event["phase"] == "started" {
            upserted_attempt_parents.push((record.attempt_id.clone(), selected_head.clone()));
            active = None;
        }
        if let Some(value) = record.event.get("display_block") {
            let chunk: DisplayChunk = serde_json::from_value(value.clone())?;
            let id = chunk.block.block_id.clone();
            let block = self
                .blocks
                .get(&id)
                .cloned()
                .unwrap_or(chunk.block);
            let length = chunk.content_offset + chunk.content_bytes;
            let origin = self.origins.get(&id).cloned();
            active = Some(id.clone());
            upserted_blocks.push((id, block, length, origin));
        } else if content(&record.event)?.is_some() {
            legacy_content_records += 1;
            active = None;
        }
        if let Some(value) = record.event.get("display_head") {
            let transition: DisplayHeadTransition = serde_json::from_value(value.clone())?;
            selected_head = transition.selected_block_id;
            if record.event["phase"] == "display_head_selected" {
                selection_known = record.event["selected_head_known"]
                    .as_bool()
                    .unwrap_or(true);
            }
            if record.event.get("display_block").is_none() {
                active = None;
            }
        }
        if matches!(
            record.event["phase"].as_str(),
            Some("validated" | "invalidated")
        ) {
            active = None;
        }
        if record.event["phase"] == "display_checkpoint" {
            let checkpoint = record.event["checkpoint_id"]
                .as_str()
                .ok_or_else(|| failure("display checkpoint identity missing"))?;
            let selected = serde_json::from_value(record.event["selected_head"].clone())?;
            upserted_checkpoints.push((checkpoint.into(), selected));
        }
        Ok(GraphDelta {
            meta: GraphMeta {
                sequence: record.sequence,
                hash,
                selected_head,
                selection_known,
                legacy_content_records,
                projection_incomplete,
                high_water: record.sequence,
                unresolved_selection,
                scope: self.scope.clone(),
                active,
            },
            upserted_blocks,
            upserted_checkpoints,
            upserted_attempt_parents,
            upserted_selection_intents,
            removed_selection_intents,
        })
    }

    pub(super) fn apply_delta(&mut self, delta: &GraphDelta) {
        for (id, block, length, origin) in &delta.upserted_blocks {
            self.lengths.insert(id.clone(), *length);
            if let Some(scope) = origin {
                self.origins.insert(id.clone(), scope.clone());
            }
            self.blocks.entry(id.clone()).or_insert_with(|| block.clone());
        }
        for (checkpoint, selected) in &delta.upserted_checkpoints {
            self.checkpoints.insert(checkpoint.clone(), selected.clone());
        }
        for (attempt, parent) in &delta.upserted_attempt_parents {
            self.attempt_parents.insert(attempt.clone(), parent.clone());
        }
        for (attempt, intent) in &delta.upserted_selection_intents {
            self.selection_intents.insert(attempt.clone(), intent.clone());
        }
        for attempt in &delta.removed_selection_intents {
            self.selection_intents.remove(attempt);
        }
        self.selected_head = delta.meta.selected_head.clone();
        self.selection_known = delta.meta.selection_known;
        self.legacy_content_records = delta.meta.legacy_content_records;
        self.projection_incomplete = delta.meta.projection_incomplete;
        self.high_water = delta.meta.high_water;
        self.unresolved_selection = delta.meta.unresolved_selection;
        self.active = delta.meta.active.clone();
        self.pending_selection =
            if self.unresolved_selection || !self.selection_intents.is_empty() {
                Some(
                    serde_json::json!({"intents":self.selection_intents,"unresolved":self.unresolved_selection}),
                )
            } else {
                None
            };
    }

    pub fn apply(&mut self, record: &ArchiveRecord) -> Result<(), Error> {
        let delta = self.plan_delta(record, String::new())?;
        self.apply_delta(&delta);
        Ok(())
    }

    pub(super) fn from_parts(
        meta: GraphMeta,
        blocks: Vec<(String, DisplayBlock, u64, Option<DisplayScope>)>,
        checkpoints: BTreeMap<String, Option<String>>,
        attempt_parents: BTreeMap<String, Option<String>>,
        selection_intents: BTreeMap<String, serde_json::Value>,
    ) -> Self {
        let mut graph = Self::empty(meta.scope);
        for (id, block, length, origin) in blocks {
            graph.lengths.insert(id.clone(), length);
            if let Some(scope) = origin {
                graph.origins.insert(id.clone(), scope);
            }
            graph.blocks.insert(id, block);
        }
        graph.checkpoints = checkpoints;
        graph.attempt_parents = attempt_parents;
        graph.selection_intents = selection_intents;
        graph.selected_head = meta.selected_head;
        graph.selection_known = meta.selection_known;
        graph.legacy_content_records = meta.legacy_content_records;
        graph.projection_incomplete = meta.projection_incomplete;
        graph.high_water = meta.high_water;
        graph.unresolved_selection = meta.unresolved_selection;
        graph.active = meta.active;
        graph.pending_selection =
            if graph.unresolved_selection || !graph.selection_intents.is_empty() {
                Some(
                    serde_json::json!({"intents":graph.selection_intents,"unresolved":graph.unresolved_selection}),
                )
            } else {
                None
            };
        graph
    }
    #[allow(dead_code)]
    pub(super) fn checkpoint(&self, hash: String) -> DisplayGraphCheckpoint {
        DisplayGraphCheckpoint {
            sequence: self.high_water,
            hash,
            blocks: self.blocks.clone(),
            selected_head: self.selected_head.clone(),
            selection_known: self.selection_known,
            legacy_content_records: self.legacy_content_records,
            projection_incomplete: self.projection_incomplete,
            high_water: self.high_water,
            checkpoints: self.checkpoints.clone(),
            attempt_parents: self.attempt_parents.clone(),
            pending_selection: self.pending_selection.clone(),
            origins: self.origins.clone(),
            selection_intents: self.selection_intents.clone(),
            unresolved_selection: self.unresolved_selection,
            scope: self.scope.clone(),
            lengths: self.lengths.clone(),
            active: self.active.clone(),
        }
    }
    pub(super) fn from_checkpoint(cp: DisplayGraphCheckpoint) -> Self {
        Self {
            blocks: cp.blocks,
            selected_head: cp.selected_head,
            selection_known: cp.selection_known,
            legacy_content_records: cp.legacy_content_records,
            projection_incomplete: cp.projection_incomplete,
            high_water: cp.high_water,
            checkpoints: cp.checkpoints,
            attempt_parents: cp.attempt_parents,
            pending_selection: cp.pending_selection,
            origins: cp.origins,
            selection_intents: cp.selection_intents,
            unresolved_selection: cp.unresolved_selection,
            scope: cp.scope,
            lengths: cp.lengths,
            active: cp.active,
        }
    }
}
fn content(event: &serde_json::Value) -> Result<Option<(String, String, u64)>, Error> {
    if event["phase"] == "display_canonical" {
        let kind = event["block_type"]
            .as_str()
            .filter(|kind| !kind.is_empty())
            .ok_or_else(|| failure("display canonical block type missing"))?;
        if event.get("content").is_none() {
            return Err(failure("display canonical content missing"));
        }
        return Ok(Some((
            kind.into(),
            format!("canonical:{kind}"),
            serde_json::to_vec(&event["content"])?.len() as u64,
        )));
    }
    let (kind, key, field) = match event["phase"].as_str() {
        Some("reasoning_delta") => ("reasoning", "reasoning".into(), "text"),
        Some("text_delta") => ("text", "text".into(), "text"),
        Some("tool_call_delta") => ("tool_call", format!("tool:{}", event["index"]), "arguments"),
        _ => return Ok(None),
    };
    let text = event[field]
        .as_str()
        .ok_or_else(|| failure("display content field is not text"))?;
    Ok(Some((kind.into(), key, text.len() as u64)))
}
