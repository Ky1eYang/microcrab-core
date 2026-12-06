use super::{DEFAULT_FRAME_BYTES, validate_frame_bytes, validate_line};
use crate::{
    audit::AuditScope,
    record_frames::{self, MAGIC, SQLITE_FRAME_BYTES},
    sqlite::{failure, open, open_read_only_table},
};
use microcrab_session::Error;
use rusqlite::{
    Connection, OptionalExtension, Params, Statement, Transaction, TransactionBehavior, params,
};
use std::path::Path;

pub struct SqliteUsageStore {
    connection: Connection,
    key: LedgerKey,
    max_frame_bytes: usize,
    head: i64,
}

struct LedgerKey {
    scope: AuditScope,
    name: String,
}

impl LedgerKey {
    fn new(scope: AuditScope, name: &str) -> Result<Self, Error> {
        scope.validate()?;
        if !matches!(name, "usage.jsonl" | "aggregate_usage.jsonl") {
            return Err(Error::config("invalid usage ledger"));
        }
        Ok(Self {
            scope,
            name: name.into(),
        })
    }

    fn fields(&self) -> [&str; 4] {
        [
            &self.scope.owner,
            &self.scope.root_session,
            &self.scope.session,
            &self.name,
        ]
    }

    fn head(&self, connection: &Connection) -> Result<i64, Error> {
        connection.query_row(
            "SELECT coalesce(max(id),0) FROM usage_records WHERE owner=?1 AND root_session=?2 AND session=?3 AND ledger=?4",
            self.fields(),
            |row| row.get(0),
        ).map_err(failure)
    }

    fn contains(&self, connection: &Connection, id: i64) -> Result<bool, Error> {
        let [owner, root, session, name] = self.fields();
        connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM usage_records WHERE id=?5 AND owner=?1 AND root_session=?2 AND session=?3 AND ledger=?4)",
            params![owner, root, session, name, id],
            |row| row.get(0),
        ).map_err(failure)
    }

    fn checkpoint(&self, connection: &Connection) -> Result<Option<(i64, Vec<u8>)>, Error> {
        let has_totals: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='usage_totals')",
            [],
            |row| row.get(0),
        ).map_err(failure)?;
        if !has_totals {
            return Ok(None);
        }
        let checkpoint = connection.query_row(
            "SELECT last_id, CASE WHEN typeof(summary)='blob' THEN summary END FROM usage_totals WHERE owner=?1 AND root_session=?2 AND session=?3 AND ledger=?4",
            self.fields(),
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Option<Vec<u8>>>(1)?)),
        ).optional().map_err(failure)?;
        let Some((id, Some(summary))) = checkpoint else {
            return Ok(None);
        };
        if id <= 0 || !self.contains(connection, id)? {
            return Ok(None);
        }
        let Some(descriptor) = summary.strip_prefix(MAGIC) else {
            return Ok(Some((id, summary)));
        };
        let mut read = connection.prepare_cached(
            "SELECT ordinal, CASE WHEN length(frame)<=?5 THEN frame END FROM usage_summary_fragments
             WHERE owner=?1 AND root_session=?2 AND session=?3 AND ledger=?4 ORDER BY ordinal",
        ).map_err(failure)?;
        let [owner, root, session, name] = self.fields();
        let summary = read_fragments(
            &mut read,
            params![owner, root, session, name, SQLITE_FRAME_BYTES as i64],
            descriptor,
        )?;
        Ok(Some((id, summary)))
    }

    fn visit_after(
        &self,
        connection: &Connection,
        after: i64,
        mut visit: impl FnMut(Vec<u8>) -> Result<(), Error>,
    ) -> Result<i64, Error> {
        let mut select = connection.prepare_cached(
            "SELECT id, record FROM usage_records WHERE owner=?1 AND root_session=?2 AND session=?3 AND ledger=?4 AND id>?5 ORDER BY id",
        ).map_err(failure)?;
        let [owner, root, session, name] = self.fields();
        let mut rows = select
            .query(params![owner, root, session, name, after])
            .map_err(failure)?;
        let mut last_id = after;
        while let Some(row) = rows.next().map_err(failure)? {
            let id: i64 = row.get(0).map_err(failure)?;
            let record: Vec<u8> = row.get(1).map_err(failure)?;
            let record = if let Some(descriptor) = record.strip_prefix(MAGIC) {
                let mut read = connection.prepare_cached(
                    "SELECT ordinal, CASE WHEN length(frame)<=?2 THEN frame END FROM usage_record_fragments WHERE record_id=?1 ORDER BY ordinal",
                ).map_err(failure)?;
                let bytes = read_fragments(
                    &mut read,
                    params![id, SQLITE_FRAME_BYTES as i64],
                    descriptor,
                )?;
                validate_line(&bytes)?;
                bytes
            } else {
                record
            };
            visit(record)?;
            last_id = id;
        }
        Ok(last_id)
    }

    fn replay<T: Default>(
        &self,
        connection: &Connection,
        decode: impl FnOnce(&[u8]) -> Option<T>,
        mut apply: impl FnMut(&mut T, &[u8]) -> Result<(), Error>,
    ) -> Result<(T, i64), Error> {
        let (after, mut total) = self
            .checkpoint(connection)?
            .and_then(|(id, payload)| decode(&payload).map(|total| (id, total)))
            .unwrap_or_default();
        let end = self.visit_after(connection, after, |row| apply(&mut total, &row))?;
        Ok((total, end))
    }
}

fn schema(connection: &Connection) -> Result<(), Error> {
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS usage_records(
            id INTEGER PRIMARY KEY, owner TEXT NOT NULL, root_session TEXT NOT NULL,
            session TEXT NOT NULL, ledger TEXT NOT NULL, record BLOB NOT NULL);
        CREATE INDEX IF NOT EXISTS usage_scope ON usage_records(owner,root_session,session,ledger,id);
        CREATE TABLE IF NOT EXISTS usage_totals(
            owner TEXT NOT NULL, root_session TEXT NOT NULL, session TEXT NOT NULL, ledger TEXT NOT NULL,
            last_id INTEGER NOT NULL, summary BLOB NOT NULL,
            PRIMARY KEY(owner,root_session,session,ledger));
        CREATE TABLE IF NOT EXISTS usage_record_fragments(
            record_id INTEGER NOT NULL, ordinal INTEGER NOT NULL, frame BLOB NOT NULL,
            PRIMARY KEY(record_id,ordinal), FOREIGN KEY(record_id) REFERENCES usage_records(id) ON DELETE CASCADE);
        CREATE TABLE IF NOT EXISTS usage_summary_fragments(
            owner TEXT NOT NULL, root_session TEXT NOT NULL, session TEXT NOT NULL, ledger TEXT NOT NULL,
            ordinal INTEGER NOT NULL, frame BLOB NOT NULL,
            PRIMARY KEY(owner,root_session,session,ledger,ordinal),
            FOREIGN KEY(owner,root_session,session,ledger) REFERENCES usage_totals(owner,root_session,session,ledger) ON DELETE CASCADE);",
    ).map_err(failure)
}

fn read_fragments(
    statement: &mut Statement<'_>,
    params: impl Params,
    descriptor: &[u8],
) -> Result<Vec<u8>, Error> {
    let length = descriptor
        .try_into()
        .ok()
        .and_then(|bytes| usize::try_from(u64::from_be_bytes(bytes)).ok())
        .filter(|length| *length != 0)
        .ok_or_else(|| Error::audit("invalid SQLite usage fragment descriptor"))?;
    let rows = statement.query(params).map_err(failure)?;
    let decoded =
        record_frames::read(record_frames::FragmentRows::new(rows), length).map_err(|error| {
            match error {
                Error::Limit(_) => Error::audit("SQLite usage fragment length mismatch"),
                error => error,
            }
        })?;
    if decoded.len() != length {
        return Err(Error::audit("SQLite usage fragment length mismatch"));
    }
    Ok(decoded)
}

fn write_value(
    bytes: &[u8],
    cap: usize,
    insert: impl FnOnce(&[u8]) -> Result<(), Error>,
    mut insert_frame: impl FnMut(i64, &[u8]) -> Result<(), Error>,
) -> Result<(), Error> {
    if bytes.len() <= cap {
        return insert(bytes);
    }
    let mut descriptor = [0; MAGIC.len() + 8];
    descriptor[..MAGIC.len()].copy_from_slice(MAGIC);
    descriptor[MAGIC.len()..].copy_from_slice(&(bytes.len() as u64).to_be_bytes());
    insert(&descriptor)?;
    let mut frame = Vec::new();
    for (ordinal, (header, payload)) in record_frames::frames(bytes, cap).enumerate() {
        frame.clear();
        frame.extend_from_slice(&header);
        frame.extend_from_slice(payload);
        insert_frame(ordinal as i64, &frame)?;
    }
    Ok(())
}

impl SqliteUsageStore {
    pub fn open(path: &Path, scope: AuditScope, name: &str) -> Result<Self, Error> {
        Self::open_with_frame_bytes(path, scope, name, DEFAULT_FRAME_BYTES)
    }

    pub fn open_with_frame_bytes(
        path: &Path,
        scope: AuditScope,
        name: &str,
        max_frame_bytes: usize,
    ) -> Result<Self, Error> {
        validate_frame_bytes(max_frame_bytes)?;
        let key = LedgerKey::new(scope, name)?;
        let mut connection = open(path, "usage")?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(failure)?;
        schema(&tx)?;
        let head = key.head(&tx)?;
        tx.commit().map_err(failure)?;
        Ok(Self {
            connection,
            key,
            max_frame_bytes: max_frame_bytes.min(SQLITE_FRAME_BYTES),
            head,
        })
    }

    pub fn recover<T: Default>(
        &mut self,
        decode: impl FnOnce(&[u8]) -> Option<T>,
        apply: impl FnMut(&mut T, &[u8]) -> Result<(), Error>,
    ) -> Result<T, Error> {
        let tx = self.connection.transaction().map_err(failure)?;
        let (total, head) = self.key.replay(&tx, decode, apply)?;
        tx.commit().map_err(failure)?;
        self.head = head;
        Ok(total)
    }

    pub fn inspect_replay<T: Default>(
        path: &Path,
        scope: &AuditScope,
        name: &str,
        decode: impl FnOnce(&[u8]) -> Option<T>,
        apply: impl FnMut(&mut T, &[u8]) -> Result<(), Error>,
    ) -> Result<T, Error> {
        let key = LedgerKey::new(scope.clone(), name)?;
        let Some(connection) = open_read_only_table(path, "usage_records")? else {
            return Ok(T::default());
        };
        Ok(key.replay(&connection, decode, apply)?.0)
    }

    pub fn read(&self) -> Result<Vec<Vec<u8>>, Error> {
        self.read_after(0).map(|(_, rows)| rows)
    }

    pub fn read_checkpoint(&self) -> Result<Option<(i64, Vec<u8>)>, Error> {
        let tx = self.connection.unchecked_transaction().map_err(failure)?;
        let checkpoint = self.key.checkpoint(&tx)?;
        tx.commit().map_err(failure)?;
        Ok(checkpoint)
    }

    pub fn read_after(&self, after_id: i64) -> Result<(i64, Vec<Vec<u8>>), Error> {
        let tx = self.connection.unchecked_transaction().map_err(failure)?;
        let result = read_after(&self.key, &tx, after_id)?;
        tx.commit().map_err(failure)?;
        Ok(result)
    }

    pub fn save_checkpoint(&self, last_id: i64, summary: &[u8]) -> Result<(), Error> {
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)
            .map_err(failure)?;
        if last_id <= 0 || self.head != last_id || self.key.head(&tx)? != last_id {
            return Err(Error::audit(
                "SQLite usage checkpoint does not match the verified ledger end",
            ));
        }
        tx.execute("DELETE FROM usage_summary_fragments WHERE owner=?1 AND root_session=?2 AND session=?3 AND ledger=?4", self.key.fields()).map_err(failure)?;
        let [owner, root, session, name] = self.key.fields();
        let mut insert_frame = tx.prepare_cached("INSERT INTO usage_summary_fragments(owner,root_session,session,ledger,ordinal,frame) VALUES(?1,?2,?3,?4,?5,?6)").map_err(failure)?;
        write_value(
            summary,
            self.max_frame_bytes,
            |value| {
                tx.execute("INSERT INTO usage_totals(owner,root_session,session,ledger,last_id,summary) VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(owner,root_session,session,ledger) DO UPDATE SET last_id=excluded.last_id,summary=excluded.summary", params![owner, root, session, name, last_id, value]).map_err(failure)?;
                Ok(())
            },
            |ordinal, frame| {
                insert_frame
                    .execute(params![owner, root, session, name, ordinal, frame])
                    .map_err(failure)?;
                Ok(())
            },
        )?;
        drop(insert_frame);
        tx.commit().map_err(failure)?;
        Ok(())
    }

    pub fn append(&mut self, record: &[u8]) -> Result<i64, Error> {
        validate_line(record)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(failure)?;
        if self.key.head(&tx)? != self.head {
            return Err(Error::audit(
                "SQLite usage ledger changed after verification",
            ));
        }
        let [owner, root, session, name] = self.key.fields();
        let mut insert_frame = tx
            .prepare_cached(
                "INSERT INTO usage_record_fragments(record_id,ordinal,frame) VALUES(?1,?2,?3)",
            )
            .map_err(failure)?;
        let logical_id = std::cell::Cell::new(0);
        write_value(
            record,
            self.max_frame_bytes,
            |value| {
                tx.execute("INSERT INTO usage_records(owner,root_session,session,ledger,record) VALUES(?1,?2,?3,?4,?5)", params![owner, root, session, name, value]).map_err(failure)?;
                logical_id.set(tx.last_insert_rowid());
                Ok(())
            },
            |ordinal, frame| {
                // usage_record_fragments uses a composite primary key. Capture the
                // logical id once because inserting fragments also changes last_insert_rowid.
                insert_frame
                    .execute(params![logical_id.get(), ordinal, frame])
                    .map_err(failure)?;
                Ok(())
            },
        )?;
        let id = logical_id.get();
        drop(insert_frame);
        tx.commit().map_err(failure)?;
        self.head = id;
        Ok(id)
    }

    pub fn inspect(path: &Path, scope: &AuditScope, name: &str) -> Result<Vec<Vec<u8>>, Error> {
        let key = LedgerKey::new(scope.clone(), name)?;
        let Some(connection) = open_read_only_table(path, "usage_records")? else {
            return Ok(Vec::new());
        };
        Ok(read_after(&key, &connection, 0)?.1)
    }

    pub fn inspect_checkpoint(
        path: &Path,
        scope: &AuditScope,
        name: &str,
    ) -> Result<Option<(i64, Vec<Vec<u8>>, Option<Vec<u8>>)>, Error> {
        let key = LedgerKey::new(scope.clone(), name)?;
        let Some(connection) = open_read_only_table(path, "usage_records")? else {
            return Ok(None);
        };
        let checkpoint = key.checkpoint(&connection)?;
        let (end, tail) = read_after(
            &key,
            &connection,
            checkpoint.as_ref().map_or(0, |(id, _)| *id),
        )?;
        Ok(Some((end, tail, checkpoint.map(|(_, summary)| summary))))
    }
}

fn read_after(
    key: &LedgerKey,
    connection: &Connection,
    after: i64,
) -> Result<(i64, Vec<Vec<u8>>), Error> {
    let mut rows = Vec::new();
    let end = key.visit_after(connection, after, |row| {
        rows.push(row);
        Ok(())
    })?;
    Ok((end, rows))
}

#[cfg(test)]
mod tests;
