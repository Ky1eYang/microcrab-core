//! SQLite keeps canonical Audit bytes and indexes in one FULL-synchronous
//! transaction that advances the expected committed head.
use super::{
    AuditScope, AuditStore, DEFAULT_MAX_FRAME_BYTES, is_canonical_line, validate_frame_bytes,
};
use crate::lease::{WriterLease, WriterRegistry};
use crate::record_frames::{self, MAGIC, SQLITE_FRAME_BYTES};
use crate::sqlite::{failure, open, open_read_only_table};
use microcrab_session::Error;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::{
    io::{self, Cursor, Read},
    path::{Path, PathBuf},
};

static WRITERS: WriterRegistry<(PathBuf, AuditScope)> = WriterRegistry::new();
pub struct SqliteAuditStore {
    connection: Connection,
    scope: AuditScope,
    max_frame_bytes: usize,
    _lease: WriterLease<(PathBuf, AuditScope)>,
}
fn schema(connection: &Connection) -> Result<(), Error> {
    connection.execute_batch("CREATE TABLE IF NOT EXISTS audit_streams(
        owner TEXT NOT NULL, root_session TEXT NOT NULL, session TEXT NOT NULL,
        sequence INTEGER NOT NULL DEFAULT 0, hash TEXT, format TEXT,
        PRIMARY KEY(owner,root_session,session), UNIQUE(session));
        CREATE TABLE IF NOT EXISTS audit_records(
        owner TEXT NOT NULL, root_session TEXT NOT NULL, session TEXT NOT NULL,
        sequence INTEGER NOT NULL, hash TEXT NOT NULL, kind TEXT NOT NULL,
        epoch INTEGER, turn INTEGER, round INTEGER, call_id TEXT, request_hash TEXT,
        record BLOB NOT NULL, PRIMARY KEY(owner,root_session,session,sequence),
        FOREIGN KEY(owner,root_session,session) REFERENCES audit_streams(owner,root_session,session) ON DELETE CASCADE);
        CREATE INDEX IF NOT EXISTS audit_request ON audit_records(owner,root_session,session,request_hash);
        CREATE INDEX IF NOT EXISTS audit_position ON audit_records(owner,root_session,session,epoch,turn,round);
        CREATE TABLE IF NOT EXISTS audit_record_fragments(
        owner TEXT NOT NULL, root_session TEXT NOT NULL, session TEXT NOT NULL,
        sequence INTEGER NOT NULL, ordinal INTEGER NOT NULL, frame BLOB NOT NULL,
        PRIMARY KEY(owner,root_session,session,sequence,ordinal),
        FOREIGN KEY(owner,root_session,session,sequence)
           REFERENCES audit_records(owner,root_session,session,sequence) ON DELETE CASCADE);")
        .map_err(failure)
}
fn read_connection(path: &Path) -> Result<Option<Connection>, Error> {
    open_read_only_table(path, "audit_streams")
}
fn fragment_record(
    connection: &Connection,
    scope: &AuditScope,
    sequence: u64,
    descriptor: &[u8],
) -> Result<Vec<u8>, Error> {
    let length = descriptor
        .try_into()
        .ok()
        .and_then(|bytes| usize::try_from(u64::from_be_bytes(bytes)).ok())
        .filter(|length| *length != 0)
        .ok_or_else(|| Error::audit("invalid SQLite audit fragment descriptor"))?;
    let mut statement = connection
        .prepare_cached(
            "SELECT ordinal, CASE WHEN length(frame)<=?5 THEN frame END
         FROM audit_record_fragments WHERE owner=?1 AND root_session=?2 AND session=?3
         AND sequence=?4 ORDER BY ordinal",
        )
        .map_err(failure)?;
    let rows = statement
        .query(params![
            scope.owner,
            scope.root_session,
            scope.session,
            sequence,
            SQLITE_FRAME_BYTES as i64
        ])
        .map_err(failure)?;
    let record =
        record_frames::read(record_frames::FragmentRows::new(rows), length).map_err(|error| {
            match error {
                Error::Limit(_) => Error::audit("SQLite audit fragment length mismatch"),
                error => error,
            }
        })?;
    if record.len() != length {
        return Err(Error::audit("SQLite audit fragment length mismatch"));
    }
    Ok(record)
}

/// Own one read transaction and one logical record buffer. Legacy BLOBs and
/// framed records remain readable when the writer's configuration changes.
struct SnapshotReader {
    connection: Connection,
    scope: AuditScope,
    head_sequence: u64,
    head_hash: Option<String>,
    sequence: u64,
    record: Cursor<Vec<u8>>,
}
impl Read for SnapshotReader {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let copied = self.record.read(buffer)?;
        if copied != 0 {
            return Ok(copied);
        }
        if self.sequence == self.head_sequence {
            return Ok(0);
        }
        let next = self.sequence + 1;
        let loaded = self.connection.query_row(
            "SELECT hash,record FROM audit_records WHERE owner=?1 AND root_session=?2 AND session=?3 AND sequence=?4",
            params![self.scope.owner,self.scope.root_session,self.scope.session,next],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
        ).optional().map_err(|error| io::Error::other(failure(error).diagnostic_reason()))?;
        let (hash, record) = loaded.ok_or_else(|| io::Error::other("audit sequence mismatch"))?;
        let record = if let Some(descriptor) = record.strip_prefix(MAGIC) {
            fragment_record(&self.connection, &self.scope, next, descriptor).map_err(|error| {
                io::Error::new(io::ErrorKind::InvalidData, error.diagnostic_reason())
            })?
        } else {
            record
        };
        if !is_canonical_line(&record)
            || (next == self.head_sequence && Some(hash) != self.head_hash)
        {
            return Err(io::Error::other("audit committed record/head mismatch"));
        }
        self.sequence = next;
        self.record = Cursor::new(record);
        self.record.read(buffer)
    }
}
fn snapshot(
    connection: Connection,
    scope: &AuditScope,
) -> Result<Option<Box<dyn Read + Send>>, Error> {
    let head: Option<(u64, Option<String>)> = connection.query_row("SELECT sequence,hash FROM audit_streams WHERE owner=?1 AND root_session=?2 AND session=?3", params![scope.owner,scope.root_session,scope.session], |row| Ok((row.get(0)?, row.get(1)?))).optional().map_err(failure)?;
    let Some((sequence, hash)) = head else {
        return Ok(None);
    };
    let count: u64 = connection
        .query_row(
            "SELECT count(*) FROM audit_records WHERE owner=?1 AND root_session=?2 AND session=?3",
            params![scope.owner, scope.root_session, scope.session],
            |row| row.get(0),
        )
        .map_err(failure)?;
    if count != sequence || (sequence == 0 && hash.is_some()) {
        return Err(Error::audit("audit committed head mismatch"));
    }
    Ok(Some(Box::new(SnapshotReader {
        connection,
        scope: scope.clone(),
        head_sequence: sequence,
        head_hash: hash,
        sequence: 0,
        record: Cursor::new(Vec::new()),
    })))
}

impl SqliteAuditStore {
    pub fn open(path: &Path, scope: AuditScope) -> Result<Self, Error> {
        Self::open_with_frame_bytes(path, scope, DEFAULT_MAX_FRAME_BYTES)
    }

    pub fn open_with_frame_bytes(
        path: &Path,
        scope: AuditScope,
        max_frame_bytes: usize,
    ) -> Result<Self, Error> {
        validate_frame_bytes(max_frame_bytes)?;
        scope.validate()?;
        let connection = open(path, "audit")?;
        schema(&connection)?;
        let lease = WRITERS.acquire((path.canonicalize()?, scope.clone()), || {
            Error::audit("audit already has an exclusive writer")
        })?;
        connection
            .execute(
                "INSERT OR IGNORE INTO audit_streams(owner,root_session,session) VALUES(?1,?2,?3)",
                params![scope.owner, scope.root_session, scope.session],
            )
            .map_err(failure)?;
        let owned: bool = connection.query_row("SELECT EXISTS(SELECT 1 FROM audit_streams WHERE owner=?1 AND root_session=?2 AND session=?3)",params![scope.owner,scope.root_session,scope.session], |row| row.get(0)).map_err(failure)?;
        if !owned {
            return Err(Error::audit("audit stream scope mismatch"));
        }
        Ok(Self {
            connection,
            scope,
            max_frame_bytes: max_frame_bytes.min(SQLITE_FRAME_BYTES),
            _lease: lease,
        })
    }
    pub fn revision(path: &Path, scope: &AuditScope) -> Result<Option<u64>, Error> {
        scope.validate()?;
        let Some(connection) = read_connection(path)? else {
            return Ok(None);
        };
        connection.query_row("SELECT sequence FROM audit_streams WHERE owner=?1 AND root_session=?2 AND session=?3", params![scope.owner,scope.root_session,scope.session], |row| row.get(0)).optional().map_err(failure)
    }
    pub fn inspect(path: &Path, scope: &AuditScope) -> Result<Option<Box<dyn Read + Send>>, Error> {
        scope.validate()?;
        let Some(connection) = read_connection(path)? else {
            return Ok(None);
        };
        snapshot(connection, scope)
    }
    /// Purge only the authorized root's registered descendants, including child
    /// Journals that have no physical directory in SQLite mode. Owners must close
    /// their writers first. Archive never calls this operation.
    pub fn purge_root(path: &Path, owner: &str, root: &str) -> Result<(), Error> {
        if !path.try_exists()? {
            return Ok(());
        }
        let mut connection = open(path, "audit")?;
        schema(&connection)?;
        let key_path = path.canonicalize()?;
        // Hold admission through commit so a same-process opener cannot acquire
        // the stream between the live-owner check and row deletion.
        let state = WRITERS.lock();
        if state.writers.iter().any(|(path, scope)| {
            *path == key_path && scope.owner == owner && scope.root_session == root
        }) {
            return Err(Error::audit("audit scope still has a live writer"));
        }
        // Root deletion also owns display and private reply rows. Hold
        // admission through commit, in audit -> display -> reply order.
        let _display_writers =
            crate::display::DisplaySource::fence_sqlite_root_purge(&key_path, owner, root)?;
        let mut reply_writers =
            crate::dialogue_reply::RootPurgeGuard::acquire(&key_path, owner, root)?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(failure)?;
        reply_writers.delete(&tx, owner, root)?;
        for table in [
            "journal_nodes",
            "journal_heads",
            "journal_file_versions",
            "journal_file_version_meta",
            "journal_file_version_entries",
            "journal_communication",
            "journal_communication_meta",
            "journal_communication_receipts",
            "journal_communication_pending",
            "journal_mutation_ledger",
            "journal_mutation_ledger_meta",
            "journal_mutation_ledger_barriers",
            "journal_evidence",
            "journal_blobs",
            "journal_ancestry_index",
        ] {
            // Older databases need not have the sidecar table. The same exact
            // root/registered descendants predicate applies to all history rows.
            let exists: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
                    [table],
                    |row| row.get(0),
                )
                .map_err(failure)?;
            if exists {
                tx.execute(&format!("DELETE FROM {table} WHERE session_id=?3 OR session_id IN (SELECT session FROM audit_streams WHERE owner=?1 AND root_session=?2)"), params![owner,root,root]).map_err(failure)?;
            }
        }
        let has_usage: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='usage_records')",
                [],
                |row| row.get(0),
            )
            .map_err(failure)?;
        if has_usage {
            tx.execute(
                "DELETE FROM usage_records WHERE owner=?1 AND root_session=?2",
                params![owner, root],
            )
            .map_err(failure)?;
        }
        let has_totals: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='usage_totals')",
                [],
                |row| row.get(0),
            )
            .map_err(failure)?;
        if has_totals {
            tx.execute(
                "DELETE FROM usage_totals WHERE owner=?1 AND root_session=?2",
                params![owner, root],
            )
            .map_err(failure)?;
        }
        // Display storage may not exist in an older database. Do not create its
        // schema during deletion; remove only this owner's exact root scope.
        for table in [
            "display_record_fragments",
            "display_graph_kv",
            "display_graph_blocks",
            "display_graph_meta",
            "display_graph_checkpoints",
            "display_records",
            "display_streams",
        ] {
            let exists: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
                    [table],
                    |row| row.get(0),
                )
                .map_err(failure)?;
            if exists {
                tx.execute(
                    &format!("DELETE FROM {table} WHERE owner=?1 AND root_session=?2"),
                    params![owner, root],
                )
                .map_err(failure)?;
            }
        }
        tx.execute(
            "DELETE FROM audit_streams WHERE owner=?1 AND root_session=?2",
            params![owner, root],
        )
        .map_err(failure)?;
        tx.commit().map_err(failure)?;
        reply_writers.acknowledge_purge(&key_path, owner, root);
        Ok(())
    }
}
impl AuditStore for SqliteAuditStore {
    fn reader(&mut self) -> Result<Box<dyn Read + Send>, Error> {
        let connection = read_connection(&self._lease.key.0)?
            .ok_or_else(|| Error::audit("audit database disappeared"))?;
        snapshot(connection, &self.scope)?.ok_or_else(|| Error::audit("audit stream disappeared"))
    }
    fn append(
        &mut self,
        expected_sequence: u64,
        expected_hash: Option<&str>,
        sequence: u64,
        hash: &str,
        record: &[u8],
    ) -> Result<(), Error> {
        if expected_sequence.checked_add(1) != Some(sequence) || sequence > i64::MAX as u64 {
            return Err(Error::audit("audit sequence overflow"));
        }
        if !is_canonical_line(record) {
            return Err(Error::audit("invalid canonical audit line"));
        }
        let row: serde_json::Value = serde_json::from_slice(record)?;
        let data = &row["data"];
        let metadata = if data["kind"] == "effective" {
            data
        } else {
            data["record"].get("body").unwrap_or(&data["record"])
        };
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(failure)?;
        let changed = tx.execute("UPDATE audit_streams SET sequence=?4,hash=?5,format=coalesce(format,?8) WHERE owner=?1 AND root_session=?2 AND session=?3 AND sequence=?6 AND hash IS ?7", params![self.scope.owner,self.scope.root_session,self.scope.session,sequence,hash,expected_sequence,expected_hash,data["format"].as_str()]).map_err(failure)?;
        if changed != 1 {
            return Err(Error::audit("audit committed head conflict"));
        }
        let framed = record.len() > self.max_frame_bytes;
        let mut descriptor = [0; MAGIC.len() + 8];
        let inline = if framed {
            descriptor[..MAGIC.len()].copy_from_slice(MAGIC);
            descriptor[MAGIC.len()..].copy_from_slice(&(record.len() as u64).to_be_bytes());
            &descriptor[..]
        } else {
            record
        };
        tx.execute("INSERT INTO audit_records(owner,root_session,session,sequence,hash,kind,epoch,turn,round,call_id,request_hash,record) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)", params![self.scope.owner,self.scope.root_session,self.scope.session,sequence,hash,data["kind"].as_str().unwrap_or(""),metadata["epoch"].as_i64(),metadata["turn"].as_i64().or_else(||metadata["turn_id"].as_i64()),metadata["round"].as_i64(),metadata["call_id"].as_str(),data["request_hash"].as_str(),inline]).map_err(failure)?;
        if framed {
            let mut insert = tx.prepare_cached(
                "INSERT INTO audit_record_fragments(owner,root_session,session,sequence,ordinal,frame)
                 VALUES(?1,?2,?3,?4,?5,?6)",
            ).map_err(failure)?;
            let mut frame = Vec::new();
            for (ordinal, (header, payload)) in
                record_frames::frames(record, self.max_frame_bytes).enumerate()
            {
                frame.clear();
                frame.extend_from_slice(&header);
                frame.extend_from_slice(payload);
                insert
                    .execute(params![
                        self.scope.owner,
                        self.scope.root_session,
                        self.scope.session,
                        sequence,
                        ordinal,
                        &frame
                    ])
                    .map_err(failure)?;
            }
        }
        tx.commit().map_err(failure)
    }
    fn flush(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
