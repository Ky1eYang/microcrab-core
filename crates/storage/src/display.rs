//! Complete display-only observation bytes. No model-facing history authority.
//! Page limits bound record counts, never the size or cumulative retained body.
use crate::bodies::escape_json_pointer;
use crate::ir::{
    ContentDomain, Digest32, DisplayBlockEntry, DisplayLinkEntry, DisplayLinkKind, EventDetails,
    MemoryStorageInstance, OwnedSegmentedEvent, OwnerScope, RuntimeStoragePort, SegmentedEvent,
    SessionStateKind, StreamKey, StreamKind, map_store_error, map_stream_write_error, now_ms,
};
use microcrab_session::Error;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

mod graph;
use graph::GraphMeta;
pub use graph::{DisplayBlock, DisplayGraph, DisplayHeadTransition};
#[cfg(test)]
mod tests;

const NESTED_DEDUP_MIN_BYTES: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DisplayScope {
    pub owner: String,
    pub root_session: String,
    pub session: String,
}

impl DisplayScope {
    pub fn new(owner: &str, root_session: &str, session: &str) -> Self {
        Self {
            owner: owner.into(),
            root_session: root_session.into(),
            session: session.into(),
        }
    }

    fn validate(&self) -> Result<(), Error> {
        if [&self.owner, &self.root_session, &self.session]
            .iter()
            .any(|s| s.is_empty() || s.contains('\0'))
        {
            return Err(failure("invalid display scope"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveRecord {
    pub sequence: u64,
    pub attempt_id: String,
    pub event: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DisplayPage {
    pub records: Vec<ArchiveRecord>,
    pub high_water: u64,
    pub next_cursor: Option<u64>,
}

fn failure(message: &'static str) -> Error {
    Error::audit(message)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DisplayEventEnvelope {
    sequence: u64,
    attempt_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    event_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    text_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    event_shell: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    body_refs: Vec<(String, String)>,
}

fn display_origin(record: &ArchiveRecord, digest: Digest32) -> String {
    format!("display:{}:{}", record.attempt_id, digest.to_hex())
}

fn extract_nested_bodies(
    value: &mut serde_json::Value,
    pointer: &str,
    refs: &mut Vec<(String, String)>,
    blobs: &mut Vec<Vec<u8>>,
    seen: &mut HashSet<Digest32>,
) {
    match value {
        serde_json::Value::String(s) if s.len() >= NESTED_DEDUP_MIN_BYTES => {
            let bytes = s.as_bytes();
            let digest = Digest32::of_bytes(bytes);
            if seen.insert(digest) {
                blobs.push(bytes.to_vec());
            }
            refs.push((pointer.to_owned(), digest.to_hex()));
            *value = serde_json::Value::Null;
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                let child = format!("{pointer}/{}", escape_json_pointer(k));
                extract_nested_bodies(v, &child, refs, blobs, seen);
            }
        }
        serde_json::Value::Array(items) => {
            for (idx, v) in items.iter_mut().enumerate() {
                let child = format!("{pointer}/{idx}");
                extract_nested_bodies(v, &child, refs, blobs, seen);
            }
        }
        _ => {}
    }
}

/// Async durable display archive handle over a scoped `RuntimeStoragePort`.
#[derive(Clone)]
pub struct DisplayArchive {
    storage: Arc<dyn RuntimeStoragePort>,
    scope: DisplayScope,
}

impl std::fmt::Debug for DisplayArchive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DisplayArchive")
            .field("scope", &self.scope)
            .finish()
    }
}

impl DisplayArchive {
    pub fn new(storage: Arc<dyn RuntimeStoragePort>, scope: DisplayScope) -> Self {
        Self { storage, scope }
    }

    pub fn ephemeral(session_id: &str) -> Self {
        let memory = MemoryStorageInstance::ephemeral_session(session_id).unwrap_or_else(|_| {
            Arc::new(MemoryStorageInstance::with_default_frame_cap("ephemeral"))
        });
        Self::new(
            memory,
            DisplayScope::new("ephemeral", session_id, session_id),
        )
    }

    pub fn scope(&self) -> &DisplayScope {
        &self.scope
    }

    fn key(&self) -> StreamKey {
        StreamKey {
            owner: self.scope.owner.clone(),
            session_id: self.scope.session.clone(),
            kind: StreamKind::Display,
            ledger: String::new(),
        }
    }

    fn domain(&self) -> ContentDomain {
        ContentDomain::Session {
            owner: self.scope.owner.clone(),
            session_id: self.scope.session.clone(),
        }
    }

    // The stream key does not encode the root. Check the immutable directory
    // binding before accepting an observation or creating the first event.
    async fn check_scope(&self, require_live: bool) -> Result<(), Error> {
        let owner = OwnerScope::new(&self.scope.owner).map_err(map_store_error)?;
        let (scope, state) = self
            .storage
            .get_session_scope(&owner, &self.scope.session)
            .await
            .map_err(map_store_error)?
            .ok_or_else(|| Error::protocol("display session not found"))?;
        if scope.owner != self.scope.owner
            || scope.session_id != self.scope.session
            || scope.root_session != self.scope.root_session
        {
            return Err(Error::denied_with_private(
                "Display scope denied",
                "display owner, root or session differs from the directory",
            ));
        }
        if require_live
            && matches!(
                state,
                SessionStateKind::Retiring | SessionStateKind::Retired
            )
        {
            return Err(Error::Closed);
        }
        Ok(())
    }

    pub async fn open(&self) -> Result<DisplayWriter, Error> {
        self.open_with_frame_bytes(microcrab_protocol::application::MAX_FRAME_BYTES)
            .await
    }

    pub async fn open_with_frame_bytes(
        &self,
        max_frame_bytes: usize,
    ) -> Result<DisplayWriter, Error> {
        Box::pin(self.open_with_frame_bytes_inner(max_frame_bytes)).await
    }

    async fn load_graph_at(
        &self,
        high: Option<u64>,
        allow_empty_head: bool,
    ) -> Result<Option<(u64, DisplayGraph)>, Error> {
        let key = self.key();
        let domain = self.domain();
        let mut attempt = 0u8;
        let (high_water, restored) = loop {
            let Some(head_before) = crate::ir::StreamPort::get_head(&*self.storage, &key)
                .await
                .map_err(map_store_error)?
            else {
                return if allow_empty_head {
                    Ok(Some((0, DisplayGraph::empty(self.scope.clone()))))
                } else {
                    Ok(None)
                };
            };
            self.check_scope(false).await?;
            let hw = high.unwrap_or(head_before.seq).min(head_before.seq);
            if let (Some(cp_seq), Some(cp_digest)) =
                (head_before.checkpoint_seq, head_before.checkpoint)
                && cp_seq <= hw
                && let Some(meta_bytes) = self
                    .storage
                    .get_bytes(&domain, cp_digest)
                    .await
                    .map_err(map_store_error)?
                && let Ok(meta) = serde_json::from_slice::<GraphMeta>(&meta_bytes)
                && meta.sequence == cp_seq
            {
                if meta.scope != self.scope || meta.high_water != cp_seq || cp_seq > head_before.seq
                {
                    return Err(Error::audit(
                        "display checkpoint scope or sequence mismatch",
                    ));
                }
                let owner_scope = OwnerScope::new(&self.scope.owner).map_err(map_store_error)?;
                let block_rows = self
                    .storage
                    .list_display_blocks(&owner_scope, &self.scope.session)
                    .await
                    .map_err(map_store_error)?;
                let link_rows = self
                    .storage
                    .list_display_links(&owner_scope, &self.scope.session)
                    .await
                    .map_err(map_store_error)?;
                let head_after = crate::ir::StreamPort::get_head(&*self.storage, &key)
                    .await
                    .map_err(map_store_error)?;
                if head_after
                    .as_ref()
                    .map(|h| (h.seq, h.checkpoint_seq, h.checkpoint))
                    != Some((
                        head_before.seq,
                        head_before.checkpoint_seq,
                        head_before.checkpoint,
                    ))
                {
                    attempt += 1;
                    if attempt >= 8 {
                        return Err(Error::protocol(
                            "display stream changed concurrently during open",
                        ));
                    }
                    continue;
                }
                let mut blocks = BTreeMap::new();
                let mut lengths = BTreeMap::new();
                let mut origins = BTreeMap::new();
                for row in block_rows {
                    let origin = row
                        .origin_scope
                        .as_deref()
                        .map(serde_json::from_slice::<DisplayScope>)
                        .transpose()?;
                    if let Some(o) = origin {
                        origins.insert(row.block_id.clone(), o);
                    }
                    lengths.insert(row.block_id.clone(), row.content_bytes);
                    blocks.insert(
                        row.block_id.clone(),
                        DisplayBlock {
                            block_id: row.block_id,
                            parent_block_id: row.parent_block,
                            block_type: row.block_type,
                            content_ref: row.content_ref,
                            sequence: row.seq,
                            timestamp_ms: row.occurred_ms,
                            attempt_id: row.attempt,
                            stream_key: row.stream_key,
                        },
                    );
                }
                let mut checkpoints = BTreeMap::new();
                let mut attempt_parents = BTreeMap::new();
                let mut selection_intents = BTreeMap::new();
                for row in link_rows {
                    match row.kind {
                        DisplayLinkKind::Checkpoint => {
                            checkpoints.insert(row.link_key, row.target);
                        }
                        DisplayLinkKind::AttemptParent => {
                            attempt_parents.insert(row.link_key, row.target);
                        }
                        DisplayLinkKind::SelectionIntent => {
                            if let Some(bytes) = row.intent_bytes {
                                let intent: serde_json::Value = serde_json::from_slice(&bytes)?;
                                selection_intents.insert(row.link_key, intent);
                            }
                        }
                    }
                }
                let graph = DisplayGraph::from_persisted(
                    meta,
                    blocks,
                    lengths,
                    origins,
                    checkpoints,
                    attempt_parents,
                    selection_intents,
                );
                break (hw, Some((cp_seq, graph)));
            }
            break (hw, None);
        };
        let (mut after, mut graph) = match restored {
            Some((cp_seq, g)) => (cp_seq, g),
            None => (0, DisplayGraph::empty(self.scope.clone())),
        };
        while after < high_water {
            let page = self
                .query(after, Some(high_water), 128)
                .await?
                .ok_or_else(|| Error::audit("display stream vanished during open"))?;
            if page.records.is_empty() {
                return Err(Error::audit(
                    "display replay stopped before the acknowledged head",
                ));
            }
            for record in page.records {
                if record.sequence != after + 1 {
                    return Err(Error::audit("display replay sequence gap"));
                }
                graph.apply(&record)?;
                after = record.sequence;
            }
        }
        Ok(Some((high_water, graph)))
    }

    async fn open_with_frame_bytes_inner(
        &self,
        max_frame_bytes: usize,
    ) -> Result<DisplayWriter, Error> {
        if max_frame_bytes < 1024 {
            return Err(Error::config(
                "display max_frame_bytes must be at least 1024",
            ));
        }
        let (_, graph) = self
            .load_graph_at(None, true)
            .await?
            .ok_or_else(|| Error::audit("display stream vanished during open"))?;
        Ok(DisplayWriter {
            archive: self.clone(),
            graph,
        })
    }

    /// Read-only inspection does not create a writer, schema, directory or file.
    pub async fn query(
        &self,
        after: u64,
        high_water: Option<u64>,
        limit: usize,
    ) -> Result<Option<DisplayPage>, Error> {
        Box::pin(self.query_inner(after, high_water, limit)).await
    }

    async fn query_inner(
        &self,
        after: u64,
        high_water: Option<u64>,
        limit: usize,
    ) -> Result<Option<DisplayPage>, Error> {
        let key = self.key();
        let domain = self.domain();
        let Some(head) = crate::ir::StreamPort::get_head(&*self.storage, &key)
            .await
            .map_err(map_store_error)?
        else {
            return Ok(None);
        };
        self.check_scope(false).await?;
        let hw = high_water.unwrap_or(head.seq).min(head.seq);
        let events = self
            .storage
            .read_events(&key, after, limit.saturating_add(1))
            .await
            .map_err(map_store_error)?;
        let mut records = Vec::new();
        let mut next_cursor = None;
        let mut selected = Vec::new();
        for ev in events {
            if ev.seq > hw {
                break;
            }
            if selected.len() == limit {
                next_cursor = selected.last().map(|r: &crate::ir::StreamEventEntry| r.seq);
                break;
            }
            selected.push(ev);
        }
        let body_digests: Vec<Digest32> = selected.iter().map(|ev| ev.body).collect();
        let body_map = self
            .storage
            .get_bytes_batch(&domain, &body_digests)
            .await
            .map_err(map_store_error)?;
        enum Decoded {
            Full(ArchiveRecord),
            BodyRefs {
                sequence: u64,
                attempt_id: String,
                shell: serde_json::Value,
                refs: Vec<(String, Digest32)>,
            },
            TextRef {
                sequence: u64,
                attempt_id: String,
                shell: serde_json::Value,
                digest: Digest32,
            },
            EventRef {
                sequence: u64,
                attempt_id: String,
                digest: Digest32,
            },
        }
        let mut decoded = Vec::with_capacity(selected.len());
        let mut secondary_digests = Vec::new();
        for ev in &selected {
            let bytes = body_map
                .get(&ev.body)
                .ok_or_else(|| Error::audit("display event body missing from contents"))?;
            if let Ok(env) = serde_json::from_slice::<DisplayEventEnvelope>(bytes) {
                if !env.body_refs.is_empty()
                    && let Some(shell) = env.event_shell
                {
                    let mut refs = Vec::with_capacity(env.body_refs.len());
                    for (pointer, ref_hex) in env.body_refs {
                        let digest = Digest32::from_hex(&ref_hex)
                            .map_err(|_| Error::audit("invalid display body_ref digest"))?;
                        secondary_digests.push(digest);
                        refs.push((pointer, digest));
                    }
                    decoded.push(Decoded::BodyRefs {
                        sequence: env.sequence,
                        attempt_id: env.attempt_id,
                        shell,
                        refs,
                    });
                } else if let (Some(text_hex), Some(shell)) = (env.text_ref, env.event_shell) {
                    let digest = Digest32::from_hex(&text_hex)
                        .map_err(|_| Error::audit("invalid display text_ref digest"))?;
                    secondary_digests.push(digest);
                    decoded.push(Decoded::TextRef {
                        sequence: env.sequence,
                        attempt_id: env.attempt_id,
                        shell,
                        digest,
                    });
                } else if let Some(ref_hex) = env.event_ref {
                    let digest = Digest32::from_hex(&ref_hex)
                        .map_err(|_| Error::audit("invalid display event_ref digest"))?;
                    secondary_digests.push(digest);
                    decoded.push(Decoded::EventRef {
                        sequence: env.sequence,
                        attempt_id: env.attempt_id,
                        digest,
                    });
                } else {
                    return Err(Error::audit("display envelope missing payload reference"));
                }
            } else {
                decoded.push(Decoded::Full(serde_json::from_slice(bytes)?));
            }
        }
        let secondary_map = if secondary_digests.is_empty() {
            HashMap::new()
        } else {
            self.storage
                .get_bytes_batch(&domain, &secondary_digests)
                .await
                .map_err(map_store_error)?
        };
        let mut event_cache = HashMap::<Digest32, serde_json::Value>::new();
        let mut text_cache = HashMap::<Digest32, String>::new();
        for (ev, item) in selected.into_iter().zip(decoded) {
            let rec: ArchiveRecord = match item {
                Decoded::Full(rec) => rec,
                Decoded::BodyRefs {
                    sequence,
                    attempt_id,
                    mut shell,
                    refs,
                } => {
                    for (pointer, digest) in refs {
                        let text = if let Some(cached) = text_cache.get(&digest) {
                            cached.clone()
                        } else {
                            let t_bytes = secondary_map.get(&digest).ok_or_else(|| {
                                Error::audit("display nested body payload missing from contents")
                            })?;
                            let text = std::str::from_utf8(t_bytes)
                                .map_err(|_| {
                                    Error::audit("display nested body payload is not utf-8")
                                })?
                                .to_owned();
                            text_cache.insert(digest, text.clone());
                            text
                        };
                        let slot = shell
                            .pointer_mut(&pointer)
                            .filter(|slot| slot.is_null())
                            .ok_or_else(|| {
                                Error::audit("missing or duplicate display body_ref slot")
                            })?;
                        *slot = serde_json::Value::String(text);
                    }
                    ArchiveRecord {
                        sequence,
                        attempt_id,
                        event: shell,
                    }
                }
                Decoded::TextRef {
                    sequence,
                    attempt_id,
                    mut shell,
                    digest,
                } => {
                    let text = if let Some(cached) = text_cache.get(&digest) {
                        cached.clone()
                    } else {
                        let t_bytes = secondary_map.get(&digest).ok_or_else(|| {
                            Error::audit("display text payload missing from contents")
                        })?;
                        let text = std::str::from_utf8(t_bytes)
                            .map_err(|_| Error::audit("display text payload is not utf-8"))?
                            .to_owned();
                        text_cache.insert(digest, text.clone());
                        text
                    };
                    let slot = shell
                        .get_mut("text")
                        .filter(|slot| slot.is_null())
                        .ok_or_else(|| Error::audit("missing display text_ref slot"))?;
                    *slot = serde_json::Value::String(text);
                    ArchiveRecord {
                        sequence,
                        attempt_id,
                        event: shell,
                    }
                }
                Decoded::EventRef {
                    sequence,
                    attempt_id,
                    digest,
                } => {
                    let event = if let Some(cached) = event_cache.get(&digest) {
                        cached.clone()
                    } else {
                        let ev_bytes = secondary_map.get(&digest).ok_or_else(|| {
                            Error::audit("display event payload missing from contents")
                        })?;
                        let value: serde_json::Value = serde_json::from_slice(ev_bytes)?;
                        event_cache.insert(digest, value.clone());
                        value
                    };
                    ArchiveRecord {
                        sequence,
                        attempt_id,
                        event,
                    }
                }
            };
            let digest = Digest32::of_bytes(&serde_json::to_vec(&rec)?);
            if ev.key != key
                || ev.seq != rec.sequence
                || ev.event_kind != "display"
                || ev.attempt.as_deref() != Some(rec.attempt_id.as_str())
                || ev.input_hash != digest
                || ev.record_hash != Some(digest)
                || ev.origin != display_origin(&rec, digest)
            {
                return Err(Error::audit(
                    "display record disagrees with its stream event",
                ));
            }
            records.push(rec);
        }
        Ok(Some(DisplayPage {
            records,
            high_water: hw,
            next_cursor,
        }))
    }

    /// Metadata only: validates scope/head format without reading every stored body.
    pub async fn revision(&self) -> Result<Option<u64>, Error> {
        let head = crate::ir::StreamPort::get_head(&*self.storage, &self.key())
            .await
            .map_err(map_store_error)?;
        if head.is_some() {
            self.check_scope(false).await?;
        }
        Ok(head.map(|h| h.seq))
    }

    /// Reconstruct metadata from bounded pages of the immutable archive, without Context.
    pub async fn graph(&self) -> Result<Option<DisplayGraph>, Error> {
        self.graph_at(None).await
    }

    pub async fn graph_at(&self, high: Option<u64>) -> Result<Option<DisplayGraph>, Error> {
        Box::pin(self.graph_at_inner(high)).await
    }

    async fn graph_at_inner(&self, high: Option<u64>) -> Result<Option<DisplayGraph>, Error> {
        Ok(self.load_graph_at(high, false).await?.map(|(_, g)| g))
    }
}

pub struct DisplayWriter {
    archive: DisplayArchive,
    graph: DisplayGraph,
}

impl DisplayWriter {
    pub fn sequence(&self) -> u64 {
        self.graph.high_water
    }

    pub fn graph(&self) -> &DisplayGraph {
        &self.graph
    }

    async fn observe_committed(&self, after: u64, record: &ArchiveRecord) -> Result<(), Error> {
        let page = self
            .archive
            .query(after, Some(record.sequence), 1)
            .await?
            .ok_or_else(|| Error::audit("display stream missing during replay"))?;
        let [stored] = page.records.as_slice() else {
            return Err(Error::audit("display sequence missing during replay"));
        };
        if stored.sequence != record.sequence
            || serde_json::to_vec(stored)? != serde_json::to_vec(record)?
        {
            return Err(Error::protocol(
                "display sequence already bound to a different record",
            ));
        }
        self.archive.check_scope(true).await
    }

    fn encode_record(
        key: StreamKey,
        expected_sequence: u64,
        graph: &DisplayGraph,
        record: &ArchiveRecord,
        include_checkpoint: bool,
    ) -> Result<(OwnedSegmentedEvent, graph::GraphDelta), Error> {
        let full_body = serde_json::to_vec(record)?;
        let input_hash = Digest32::of_bytes(&full_body);
        let mut shell = record.event.clone();
        let mut body_refs = Vec::new();
        let mut extra_blobs = Vec::new();
        let mut seen_digests = HashSet::new();
        extract_nested_bodies(
            &mut shell,
            "",
            &mut body_refs,
            &mut extra_blobs,
            &mut seen_digests,
        );
        let envelope = if !body_refs.is_empty() {
            DisplayEventEnvelope {
                sequence: record.sequence,
                attempt_id: record.attempt_id.clone(),
                event_ref: None,
                text_ref: None,
                event_shell: Some(shell),
                body_refs,
            }
        } else if let Some(text) = record
            .event
            .as_object()
            .and_then(|o| o.get("text"))
            .and_then(serde_json::Value::as_str)
        {
            let text_bytes = text.as_bytes().to_vec();
            let text_ref = Digest32::of_bytes(&text_bytes).to_hex();
            extra_blobs.push(text_bytes);
            let mut top_shell = record.event.clone();
            if let Some(obj) = top_shell.as_object_mut() {
                obj.insert("text".to_owned(), serde_json::Value::Null);
            }
            DisplayEventEnvelope {
                sequence: record.sequence,
                attempt_id: record.attempt_id.clone(),
                event_ref: None,
                text_ref: Some(text_ref),
                event_shell: Some(top_shell),
                body_refs: Vec::new(),
            }
        } else {
            let event_bytes = serde_json::to_vec(&record.event)?;
            let event_ref = Digest32::of_bytes(&event_bytes).to_hex();
            extra_blobs.push(event_bytes);
            DisplayEventEnvelope {
                sequence: record.sequence,
                attempt_id: record.attempt_id.clone(),
                event_ref: Some(event_ref),
                text_ref: None,
                event_shell: None,
                body_refs: Vec::new(),
            }
        };
        let env_bytes = serde_json::to_vec(&envelope)?;
        let origin = display_origin(record, input_hash);
        let attempt = Some(record.attempt_id.clone());
        let occurred_ms = now_ms();
        let delta = graph.plan_delta(record, input_hash.to_hex())?;
        let checkpoint = include_checkpoint
            .then(|| serde_json::to_vec(&delta.meta))
            .transpose()?;
        let mut blocks = Vec::new();
        for (id, block, length, scope) in &delta.upserted_blocks {
            blocks.push(DisplayBlockEntry {
                owner: key.owner.clone(),
                session_id: key.session_id.clone(),
                block_id: id.clone(),
                parent_block: block.parent_block_id.clone(),
                block_type: block.block_type.clone(),
                content_ref: block.content_ref.clone(),
                content_bytes: *length,
                seq: block.sequence,
                occurred_ms: block.timestamp_ms,
                attempt: block.attempt_id.clone(),
                stream_key: block.stream_key.clone(),
                origin_scope: scope.as_ref().map(serde_json::to_vec).transpose()?,
            });
        }
        let mut links = Vec::new();
        let mut emit = |kind, id: &String, target, intent_bytes| {
            links.push(DisplayLinkEntry {
                owner: key.owner.clone(),
                session_id: key.session_id.clone(),
                kind,
                link_key: id.clone(),
                target,
                intent_bytes,
            })
        };
        for (id, target) in &delta.upserted_checkpoints {
            emit(DisplayLinkKind::Checkpoint, id, target.clone(), None);
        }
        for (id, target) in &delta.upserted_attempt_parents {
            emit(DisplayLinkKind::AttemptParent, id, target.clone(), None);
        }
        for (id, intent) in &delta.upserted_selection_intents {
            emit(
                DisplayLinkKind::SelectionIntent,
                id,
                None,
                Some(serde_json::to_vec(intent)?),
            );
        }
        for id in &delta.removed_selection_intents {
            emit(DisplayLinkKind::SelectionIntent, id, None, None);
        }
        Ok((
            OwnedSegmentedEvent {
                key,
                expected_seq: expected_sequence,
                origin,
                input_hash,
                envelope_bytes: env_bytes,
                extra_blobs,
                occurred_ms,
                details: EventDetails::Display {
                    attempt,
                    blocks,
                    links,
                    checkpoint,
                },
            },
            delta,
        ))
    }

    /// Exact expected-head append. Success means the complete record is durable.
    pub async fn append(
        &mut self,
        expected_sequence: u64,
        record: &ArchiveRecord,
    ) -> Result<(), Error> {
        let key = self.archive.key();
        if record.sequence
            != expected_sequence
                .checked_add(1)
                .ok_or_else(|| Error::protocol("display sequence exhausted"))?
        {
            return Err(Error::protocol("display append predecessor mismatch"));
        }
        if record.sequence <= self.graph.high_water {
            return self.observe_committed(expected_sequence, record).await;
        }
        let (encoded, delta) =
            Self::encode_record(key, expected_sequence, &self.graph, record, true)?;
        if expected_sequence == 0 {
            self.archive.check_scope(true).await?;
        }
        let OwnedSegmentedEvent {
            key,
            expected_seq,
            origin,
            input_hash,
            envelope_bytes,
            extra_blobs,
            occurred_ms,
            details,
        } = encoded;
        let outcome = self
            .archive
            .storage
            .append_segmented_event(SegmentedEvent {
                key,
                expected_seq,
                origin,
                input_hash,
                envelope_bytes: &envelope_bytes,
                extra_blobs,
                occurred_ms,
                details,
            })
            .await
            .map_err(map_stream_write_error)?;
        if outcome.replayed {
            self.observe_committed(expected_sequence, record).await?;
        }
        self.graph.apply_delta(&delta);
        Ok(())
    }

    /// Append a contiguous slice of records in a single durable batch commit.
    /// Only the final event in the batch emits a checkpoint snapshot.
    pub async fn append_batch(
        &mut self,
        expected_sequence: u64,
        records: &[ArchiveRecord],
    ) -> Result<(), Error> {
        if records.is_empty() {
            return Ok(());
        }
        let mut cursor = expected_sequence;
        let mut pending = Vec::new();
        for record in records {
            let expected = cursor
                .checked_add(1)
                .ok_or_else(|| Error::protocol("display sequence exhausted"))?;
            if record.sequence != expected {
                return Err(Error::protocol("display append predecessor mismatch"));
            }
            if record.sequence <= self.graph.high_water {
                self.observe_committed(cursor, record).await?;
            } else {
                pending.push((cursor, record));
            }
            cursor = record.sequence;
        }
        if pending.is_empty() {
            return Ok(());
        }
        let mut scratch = self.graph.clone();
        let key = self.archive.key();
        let last = pending.len() - 1;
        let mut events = Vec::with_capacity(pending.len());
        let mut deltas = Vec::with_capacity(pending.len());
        let needs_scope_check = pending[0].0 == 0;
        for (idx, (expected_seq, record)) in pending.iter().enumerate() {
            let (event, delta) =
                Self::encode_record(key.clone(), *expected_seq, &scratch, record, idx == last)?;
            scratch.apply_delta(&delta);
            events.push(event);
            deltas.push(delta);
        }
        if needs_scope_check {
            self.archive.check_scope(true).await?;
        }
        let outcomes = self
            .archive
            .storage
            .append_segmented_events_batch(events)
            .await
            .map_err(map_stream_write_error)?;
        if outcomes.len() != deltas.len() {
            return Err(Error::protocol(
                "display batch commit outcome count mismatch",
            ));
        }
        for ((expected_seq, record), outcome) in pending.iter().zip(outcomes.iter()) {
            if outcome.replayed {
                self.observe_committed(*expected_seq, record).await?;
            }
        }
        self.graph = scratch;
        Ok(())
    }

    pub async fn revision(&self) -> Result<u64, Error> {
        Ok(self.archive.revision().await?.unwrap_or(0))
    }

    pub async fn flush(&mut self) -> Result<(), Error> {
        Ok(())
    }
}
