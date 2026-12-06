//! FULL-synchronous, scope-isolated immutable records and transactional head CAS.
use super::graph::{DisplayBlock, DisplayGraphCheckpoint, GraphDelta, GraphMeta};
use super::*;
use crate::lease::{RegistryState, WriterLease, WriterRegistry};
use crate::sqlite::{failure as sql_failure, open, open_read_only_table};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::collections::BTreeMap;
use std::path::Path;
mod records;
use records::Records;

static WRITERS: WriterRegistry<(PathBuf, DisplayScope)> = WriterRegistry::new();
/// Retain display admission until the caller commits its root purge. Audit takes
/// its own writer lock first; display open/drop never acquire the audit lock.
pub(crate) struct RootPurgeGuard {
    _writers: std::sync::MutexGuard<'static, RegistryState<(PathBuf, DisplayScope)>>,
}
impl DisplaySource {
    pub(crate) fn fence_sqlite_root_purge(
        canonical_path: &Path,
        owner: &str,
        root: &str,
    ) -> Result<RootPurgeGuard, Error> {
        let state = WRITERS.lock();
        if state.writers.iter().any(|(path, scope)| {
            path == canonical_path && scope.owner == owner && scope.root_session == root
        }) {
            return Err(failure("display scope still has a live writer"));
        }
        Ok(RootPurgeGuard { _writers: state })
    }
}
pub(super) struct Store {
    connection: Connection,
    scope: DisplayScope,
    graph: DisplayGraph,
    max_frame_bytes: usize,
    _lease: WriterLease<(PathBuf, DisplayScope)>,
}
fn schema(connection: &Connection) -> Result<(), Error> {
    connection.execute_batch("CREATE TABLE IF NOT EXISTS display_streams(
        owner TEXT NOT NULL,root_session TEXT NOT NULL,session TEXT NOT NULL UNIQUE,
        sequence INTEGER NOT NULL DEFAULT 0,hash TEXT,
        PRIMARY KEY(owner,root_session,session));
        CREATE TABLE IF NOT EXISTS display_records(
        owner TEXT NOT NULL,root_session TEXT NOT NULL,session TEXT NOT NULL,
        sequence INTEGER NOT NULL,record BLOB NOT NULL,
        PRIMARY KEY(owner,root_session,session,sequence),
        FOREIGN KEY(owner,root_session,session) REFERENCES display_streams(owner,root_session,session) ON DELETE CASCADE);
        CREATE TABLE IF NOT EXISTS display_graph_checkpoints(
        owner TEXT NOT NULL,root_session TEXT NOT NULL,session TEXT NOT NULL,
        sequence INTEGER NOT NULL,checkpoint BLOB NOT NULL,
        PRIMARY KEY(owner,root_session,session),
        FOREIGN KEY(owner,root_session,session) REFERENCES display_streams(owner,root_session,session) ON DELETE CASCADE);
        CREATE TABLE IF NOT EXISTS display_graph_meta(
        owner TEXT NOT NULL,root_session TEXT NOT NULL,session TEXT NOT NULL,
        sequence INTEGER NOT NULL,hash TEXT NOT NULL,meta BLOB NOT NULL,
        PRIMARY KEY(owner,root_session,session),
        FOREIGN KEY(owner,root_session,session) REFERENCES display_streams(owner,root_session,session) ON DELETE CASCADE);
        CREATE TABLE IF NOT EXISTS display_graph_blocks(
        owner TEXT NOT NULL,root_session TEXT NOT NULL,session TEXT NOT NULL,
        block_id TEXT NOT NULL,block BLOB NOT NULL,content_bytes INTEGER NOT NULL,origin BLOB,
        PRIMARY KEY(owner,root_session,session,block_id),
        FOREIGN KEY(owner,root_session,session) REFERENCES display_streams(owner,root_session,session) ON DELETE CASCADE);
        CREATE TABLE IF NOT EXISTS display_graph_kv(
        owner TEXT NOT NULL,root_session TEXT NOT NULL,session TEXT NOT NULL,
        namespace TEXT NOT NULL,key TEXT NOT NULL,value BLOB NOT NULL,
        PRIMARY KEY(owner,root_session,session,namespace,key),
        FOREIGN KEY(owner,root_session,session) REFERENCES display_streams(owner,root_session,session) ON DELETE CASCADE);")
        .map_err(sql_failure)?;
    connection
        .execute_batch(records::SCHEMA)
        .map_err(sql_failure)
}
fn head(connection: &Connection, scope: &DisplayScope) -> Result<Option<Head>, Error> {
    let row: Option<(u64, Option<String>)> = connection.query_row(
        "SELECT sequence,hash FROM display_streams WHERE owner=?1 AND root_session=?2 AND session=?3",
        params![scope.owner,scope.root_session,scope.session], |row| Ok((row.get(0)?,row.get(1)?)))
        .optional().map_err(sql_failure)?;
    row.map(|(sequence, hash)| {
        let head = Head {
            sequence,
            hash,
            ..Head::empty(scope.clone())
        };
        head.validate(scope)?;
        Ok(head)
    })
    .transpose()
}
impl Store {
    pub(super) fn open(
        path: &Path,
        scope: &DisplayScope,
        max_frame_bytes: usize,
    ) -> Result<Self, Error> {
        scope.validate()?;
        let connection = open(path, "display")?;
        schema(&connection)?;
        let lease = WRITERS.acquire((path.canonicalize()?, scope.clone()), || {
            failure("display archive already has an exclusive writer")
        })?;
        connection.execute("INSERT OR IGNORE INTO display_streams(owner,root_session,session) VALUES(?1,?2,?3)",params![scope.owner,scope.root_session,scope.session]).map_err(sql_failure)?;
        if head(&connection, scope)?.is_none() {
            return Err(failure("display stream scope mismatch"));
        }
        let mut store = Self {
            connection,
            scope: scope.clone(),
            graph: DisplayGraph::empty(scope.clone()),
            max_frame_bytes,
            _lease: lease,
        };
        inspect(
            &store.connection,
            scope,
            0,
            None,
            1,
            true,
            Some(&mut store.graph),
        )?;
        Ok(store)
    }
}
impl DisplayStore for Store {
    fn append(&mut self, expected: u64, record: &ArchiveRecord) -> Result<(), Error> {
        self.graph.validate(record)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_failure)?;
        let head =
            head(&transaction, &self.scope)?.ok_or_else(|| failure("display stream missing"))?;
        validate_append(expected, &head, record)?;
        let envelope = Envelope {
            previous: head.hash.clone(),
            hash: hash(head.hash.as_deref(), record)?,
            record: record.clone(),
        };
        let delta = self.graph.plan_delta(record, envelope.hash.clone())?;
        let next = i64::try_from(record.sequence)
            .map_err(|_| failure("display sequence exceeds SQLite integer"))?;
        let frames = Records {
            connection: &transaction,
            scope: &self.scope,
        };
        let bytes = frames.write(
            "record",
            &record.sequence.to_string(),
            serde_json::to_vec(&envelope)?,
            self.max_frame_bytes,
        )?;
        transaction.execute("INSERT INTO display_records(owner,root_session,session,sequence,record) VALUES(?1,?2,?3,?4,?5)",params![self.scope.owner,self.scope.root_session,self.scope.session,next,bytes]).map_err(sql_failure)?;
        let changed = transaction.execute("UPDATE display_streams SET sequence=?4,hash=?5 WHERE owner=?1 AND root_session=?2 AND session=?3 AND sequence=?6",params![self.scope.owner,self.scope.root_session,self.scope.session,next,envelope.hash,expected]).map_err(sql_failure)?;
        if changed != 1 {
            return Err(failure("display sequence conflict"));
        }
        Self::write_delta(frames, &delta, self.max_frame_bytes)?;
        transaction.commit().map_err(sql_failure)?;
        self.graph.apply_delta(&delta);
        Ok(())
    }
    fn revision(&mut self) -> Result<u64, Error> {
        Ok(head(&self.connection, &self.scope)?
            .ok_or_else(|| failure("display stream missing"))?
            .sequence)
    }
    fn flush(&mut self) -> Result<(), Error> {
        let _ = head(&self.connection, &self.scope)?
            .ok_or_else(|| failure("display stream missing"))?;
        Ok(())
    }
}
impl Store {
    fn write_delta(frames: Records<'_>, delta: &GraphDelta, cap: usize) -> Result<(), Error> {
        let Records { connection, scope } = frames;
        let seq = i64::try_from(delta.meta.sequence)
            .map_err(|_| failure("display sequence exceeds SQLite integer"))?;
        let meta_bytes = frames.write("meta", "", serde_json::to_vec(&delta.meta)?, cap)?;
        connection
            .execute(
                "INSERT INTO display_graph_meta(owner,root_session,session,sequence,hash,meta) VALUES(?1,?2,?3,?4,?5,?6)
                ON CONFLICT(owner,root_session,session) DO UPDATE SET sequence=excluded.sequence,hash=excluded.hash,meta=excluded.meta",
                params![
                    scope.owner,
                    scope.root_session,
                    scope.session,
                    seq,
                    delta.meta.hash,
                    meta_bytes
                ],
            )
            .map_err(sql_failure)?;
        for (block_id, block, content_bytes, origin) in &delta.upserted_blocks {
            let block_bytes = frames.write("block", block_id, serde_json::to_vec(block)?, cap)?;
            let origin_bytes = if let Some(origin) = origin {
                Some(frames.write("origin", block_id, serde_json::to_vec(origin)?, cap)?)
            } else {
                frames.remove("origin", block_id)?;
                None
            };
            let content_len = i64::try_from(*content_bytes)
                .map_err(|_| failure("display content bytes exceeds SQLite integer"))?;
            connection
                .execute(
                    "INSERT INTO display_graph_blocks(owner,root_session,session,block_id,block,content_bytes,origin) VALUES(?1,?2,?3,?4,?5,?6,?7)
                    ON CONFLICT(owner,root_session,session,block_id) DO UPDATE SET block=excluded.block,content_bytes=excluded.content_bytes,origin=excluded.origin",
                    params![
                        scope.owner,
                        scope.root_session,
                        scope.session,
                        block_id,
                        block_bytes,
                        content_len,
                        origin_bytes
                    ],
                )
                .map_err(sql_failure)?;
        }
        for (checkpoint_id, selected) in &delta.upserted_checkpoints {
            connection
                .execute(
                    "INSERT INTO display_graph_kv(owner,root_session,session,namespace,key,value) VALUES(?1,?2,?3,'checkpoint',?4,?5)
                    ON CONFLICT(owner,root_session,session,namespace,key) DO UPDATE SET value=excluded.value",
                    params![
                        scope.owner,
                        scope.root_session,
                        scope.session,
                        checkpoint_id,
                        frames.write("checkpoint", checkpoint_id, serde_json::to_vec(selected)?, cap)?
                    ],
                )
                .map_err(sql_failure)?;
        }
        for (attempt_id, parent) in &delta.upserted_attempt_parents {
            connection
                .execute(
                    "INSERT INTO display_graph_kv(owner,root_session,session,namespace,key,value) VALUES(?1,?2,?3,'attempt_parent',?4,?5)
                    ON CONFLICT(owner,root_session,session,namespace,key) DO UPDATE SET value=excluded.value",
                    params![
                        scope.owner,
                        scope.root_session,
                        scope.session,
                        attempt_id,
                        frames.write("attempt_parent", attempt_id, serde_json::to_vec(parent)?, cap)?
                    ],
                )
                .map_err(sql_failure)?;
        }
        for (attempt_id, intent) in &delta.upserted_selection_intents {
            connection
                .execute(
                    "INSERT INTO display_graph_kv(owner,root_session,session,namespace,key,value) VALUES(?1,?2,?3,'selection_intent',?4,?5)
                    ON CONFLICT(owner,root_session,session,namespace,key) DO UPDATE SET value=excluded.value",
                    params![
                        scope.owner,
                        scope.root_session,
                        scope.session,
                        attempt_id,
                        frames.write("selection_intent", attempt_id, serde_json::to_vec(intent)?, cap)?
                    ],
                )
                .map_err(sql_failure)?;
        }
        for attempt_id in &delta.removed_selection_intents {
            frames.remove("selection_intent", attempt_id)?;
            connection
                .execute(
                    "DELETE FROM display_graph_kv WHERE owner=?1 AND root_session=?2 AND session=?3 AND namespace='selection_intent' AND key=?4",
                    params![scope.owner, scope.root_session, scope.session, attempt_id],
                )
                .map_err(sql_failure)?;
        }
        Ok(())
    }
}
fn table_exists(connection: &Connection, name: &str) -> Result<bool, Error> {
    connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
            [name],
            |row| row.get(0),
        )
        .map_err(sql_failure)
}
fn inspect(
    connection: &Connection,
    scope: &DisplayScope,
    after: u64,
    high: Option<u64>,
    limit: usize,
    verify_all: bool,
    mut graph: Option<&mut DisplayGraph>,
) -> Result<Option<DisplayPage>, Error> {
    let Some(head) = head(connection, scope)? else {
        return Ok(None);
    };
    let high_water = page_bounds(&head, after, high, limit)?;
    let frames = Records { connection, scope };
    if verify_all {
        let count: u64 = connection.query_row("SELECT count(*) FROM display_records WHERE owner=?1 AND root_session=?2 AND session=?3",params![scope.owner,scope.root_session,scope.session],|row|row.get(0)).map_err(sql_failure)?;
        if count != head.sequence {
            return Err(failure("display committed row count mismatch"));
        }
    }
    let end = if verify_all {
        head.sequence
    } else {
        high_water.min(after.saturating_add(u64::try_from(limit).unwrap_or(u64::MAX)))
    };
    let mut sequence = after;
    let mut previous = if verify_all && after == 0 {
        let mut resumed = None;
        if table_exists(connection, "display_graph_meta")?
            && let Some((meta_seq, meta_hash, meta_bytes)) = connection
                .query_row(
                    "SELECT sequence,hash,meta FROM display_graph_meta WHERE owner=?1 AND root_session=?2 AND session=?3",
                    params![scope.owner, scope.root_session, scope.session],
                    |row| Ok((row.get::<_, u64>(0)?, row.get::<_, String>(1)?, row.get::<_, Vec<u8>>(2)?)),
                )
                .optional()
                .map_err(sql_failure)?
        {
            let meta: GraphMeta = serde_json::from_slice(&frames.read("meta", "", meta_bytes)?)?;
            if meta.sequence == meta_seq
                && meta.hash == meta_hash
                && meta.sequence > 0
                && meta.sequence <= head.sequence
                && meta.high_water == meta.sequence
                && meta.scope == *scope
            {
                let rec_bytes: Vec<u8> = connection
                    .query_row(
                        "SELECT record FROM display_records WHERE owner=?1 AND root_session=?2 AND session=?3 AND sequence=?4",
                        params![scope.owner, scope.root_session, scope.session, meta.sequence],
                        |row| row.get(0),
                    )
                    .map_err(sql_failure)?;
                let boundary = envelope(&frames, meta.sequence, rec_bytes)?;
                check(&boundary, meta.sequence, boundary.previous.as_deref())?;
                if boundary.hash != meta.hash {
                    return Err(failure("display incremental graph hash mismatch"));
                }
                if let Some(g) = graph.as_deref_mut() {
                    let mut blocks = Vec::new();
                    let mut block_stmt = connection
                        .prepare("SELECT block_id,block,content_bytes,origin FROM display_graph_blocks WHERE owner=?1 AND root_session=?2 AND session=?3")
                        .map_err(sql_failure)?;
                    let mut block_rows = block_stmt
                        .query(params![scope.owner, scope.root_session, scope.session])
                        .map_err(sql_failure)?;
                    while let Some(row) = block_rows.next().map_err(sql_failure)? {
                        let id: String = row.get(0).map_err(sql_failure)?;
                        let block_bytes: Vec<u8> = row.get(1).map_err(sql_failure)?;
                        let content_bytes: u64 = row.get(2).map_err(sql_failure)?;
                        let origin_bytes: Option<Vec<u8>> = row.get(3).map_err(sql_failure)?;
                        let block: DisplayBlock = serde_json::from_slice(&frames.read("block", &id, block_bytes)?)?;
                        let origin: Option<DisplayScope> =
                            origin_bytes.map(|bytes| -> Result<_, Error> {
                                Ok(serde_json::from_slice(&frames.read("origin", &id, bytes)?)?)
                            }).transpose()?;
                        blocks.push((id, block, content_bytes, origin));
                    }
                    let mut checkpoints = BTreeMap::new();
                    let mut attempt_parents = BTreeMap::new();
                    let mut selection_intents = BTreeMap::new();
                    let mut kv_stmt = connection
                        .prepare("SELECT namespace,key,value FROM display_graph_kv WHERE owner=?1 AND root_session=?2 AND session=?3")
                        .map_err(sql_failure)?;
                    let mut kv_rows = kv_stmt
                        .query(params![scope.owner, scope.root_session, scope.session])
                        .map_err(sql_failure)?;
                    while let Some(row) = kv_rows.next().map_err(sql_failure)? {
                        let ns: String = row.get(0).map_err(sql_failure)?;
                        let key: String = row.get(1).map_err(sql_failure)?;
                        let val_bytes: Vec<u8> = row.get(2).map_err(sql_failure)?;
                        match ns.as_str() {
                            "checkpoint" => {
                                checkpoints.insert(key.clone(), serde_json::from_slice(&frames.read(&ns, &key, val_bytes)?)?);
                            }
                            "attempt_parent" => {
                                attempt_parents.insert(key.clone(), serde_json::from_slice(&frames.read(&ns, &key, val_bytes)?)?);
                            }
                            "selection_intent" => {
                                selection_intents.insert(key.clone(), serde_json::from_slice(&frames.read(&ns, &key, val_bytes)?)?);
                            }
                            _ => {}
                        }
                    }
                    *g = DisplayGraph::from_parts(
                        meta.clone(),
                        blocks,
                        checkpoints,
                        attempt_parents,
                        selection_intents,
                    );
                }
                sequence = meta.sequence;
                resumed = Some(boundary.hash);
            }
        }
        if resumed.is_none()
            && table_exists(connection, "display_graph_checkpoints")?
            && let Some((cp_seq, cp_bytes)) = connection
                .query_row(
                    "SELECT sequence,checkpoint FROM display_graph_checkpoints WHERE owner=?1 AND root_session=?2 AND session=?3",
                    params![scope.owner, scope.root_session, scope.session],
                    |row| Ok((row.get::<_, u64>(0)?, row.get::<_, Vec<u8>>(1)?)),
                )
                .optional()
                .map_err(sql_failure)?
        {
            let cp: DisplayGraphCheckpoint = serde_json::from_slice(&cp_bytes)?;
            if cp.sequence == cp_seq
                && cp.sequence > 0
                && cp.sequence <= head.sequence
                && cp.high_water == cp.sequence
                && cp.scope == *scope
            {
                let rec_bytes: Vec<u8> = connection
                    .query_row(
                        "SELECT record FROM display_records WHERE owner=?1 AND root_session=?2 AND session=?3 AND sequence=?4",
                        params![scope.owner, scope.root_session, scope.session, cp.sequence],
                        |row| row.get(0),
                    )
                    .map_err(sql_failure)?;
                let boundary = envelope(&frames, cp.sequence, rec_bytes)?;
                check(&boundary, cp.sequence, boundary.previous.as_deref())?;
                if boundary.hash != cp.hash {
                    return Err(failure("display checkpoint hash mismatch"));
                }
                sequence = cp.sequence;
                if let Some(g) = graph.as_deref_mut() {
                    *g = DisplayGraph::from_checkpoint(cp);
                }
                resumed = Some(boundary.hash);
            }
        }
        resumed
    } else if sequence == 0 {
        None
    } else {
        let bytes: Vec<u8> = connection.query_row("SELECT record FROM display_records WHERE owner=?1 AND root_session=?2 AND session=?3 AND sequence=?4",params![scope.owner,scope.root_session,scope.session,sequence],|row|row.get(0)).map_err(sql_failure)?;
        let boundary = envelope(&frames, sequence, bytes)?;
        check(&boundary, sequence, boundary.previous.as_deref())?;
        Some(boundary.hash)
    };
    let mut statement = connection.prepare("SELECT sequence,record FROM display_records WHERE owner=?1 AND root_session=?2 AND session=?3 AND sequence>?4 AND sequence<=?5 ORDER BY sequence").map_err(sql_failure)?;
    let mut rows = statement
        .query(params![
            scope.owner,
            scope.root_session,
            scope.session,
            sequence,
            end
        ])
        .map_err(sql_failure)?;
    let mut records = Vec::new();
    while let Some(row) = rows.next().map_err(sql_failure)? {
        sequence = sequence
            .checked_add(1)
            .ok_or_else(|| failure("display sequence overflow"))?;
        let stored: u64 = row.get(0).map_err(sql_failure)?;
        let bytes: Vec<u8> = row.get(1).map_err(sql_failure)?;
        let envelope = envelope(&frames, stored, bytes)?;
        if stored != sequence {
            return Err(failure("display committed sequence mismatch"));
        }
        check(&envelope, sequence, previous.as_deref())?;
        if let Some(graph) = graph.as_deref_mut() {
            graph.apply(&envelope.record)?;
        }
        previous = Some(envelope.hash);
        if sequence > after && sequence <= high_water && records.len() < limit {
            records.push(envelope.record);
        }
    }
    if sequence != end || (end == head.sequence && previous != head.hash) {
        return Err(failure("display committed head mismatch"));
    }
    let last = records.last().map_or(after, |record| record.sequence);
    Ok(Some(DisplayPage {
        records,
        high_water,
        next_cursor: (last < high_water).then_some(last),
    }))
}
fn envelope(frames: &Records<'_>, sequence: u64, bytes: Vec<u8>) -> Result<Envelope, Error> {
    Ok(serde_json::from_slice(&frames.read(
        "record",
        &sequence.to_string(),
        bytes,
    )?)?)
}

fn read_connection(path: &Path, scope: &DisplayScope) -> Result<Option<Connection>, Error> {
    scope.validate()?;
    open_read_only_table(path, "display_streams")
}
pub(super) fn revision(path: &Path, scope: &DisplayScope) -> Result<Option<u64>, Error> {
    let Some(connection) = read_connection(path, scope)? else {
        return Ok(None);
    };
    Ok(head(&connection, scope)?.map(|head| head.sequence))
}
pub(super) fn query(
    path: &Path,
    scope: &DisplayScope,
    after: u64,
    high: Option<u64>,
    limit: usize,
) -> Result<Option<DisplayPage>, Error> {
    let Some(connection) = read_connection(path, scope)? else {
        return Ok(None);
    };
    inspect(&connection, scope, after, high, limit, false, None)
}
