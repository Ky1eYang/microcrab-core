//! Physical SQLite rows for owner-scoped Directory records.
use crate::{record_frames, sqlite::failure};
use microcrab_session::Error;
use rusqlite::{Connection, params};

pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS directory_session_fragments(
        id TEXT NOT NULL REFERENCES directory_sessions(id) ON DELETE CASCADE,
        ordinal INTEGER NOT NULL, body BLOB NOT NULL, PRIMARY KEY(id,ordinal));
    CREATE TABLE IF NOT EXISTS directory_operation_fragments(
        id TEXT NOT NULL REFERENCES directory_operations(id) ON DELETE CASCADE,
        ordinal INTEGER NOT NULL, body BLOB NOT NULL, PRIMARY KEY(id,ordinal));";

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Session,
    Operation,
}

/// The caller checks exact owner and revision and publishes this descriptor in
/// the same transaction. Deferred linkage is unnecessary: the base row is
/// inserted/updated before its fragments.
pub(super) fn write(
    db: &Connection,
    kind: Kind,
    id: &str,
    body: &[u8],
    cap: usize,
    write_base: impl FnOnce(&[u8]) -> Result<(), Error>,
) -> Result<(), Error> {
    let (delete, insert) = match kind {
        Kind::Session => (
            "DELETE FROM directory_session_fragments WHERE id=?1",
            "INSERT INTO directory_session_fragments(id,ordinal,body) VALUES(?1,?2,?3)",
        ),
        Kind::Operation => (
            "DELETE FROM directory_operation_fragments WHERE id=?1",
            "INSERT INTO directory_operation_fragments(id,ordinal,body) VALUES(?1,?2,?3)",
        ),
    };
    let cap = cap.min(record_frames::SQLITE_FRAME_BYTES);
    if body.len() <= cap {
        write_base(body)?;
        db.execute(delete, [id]).map_err(failure)?;
        return Ok(());
    }
    let mut marker = record_frames::MAGIC.to_vec();
    marker.extend_from_slice(&(body.len() as u64).to_be_bytes());
    write_base(&marker)?;
    db.execute(delete, [id]).map_err(failure)?;
    let mut insert = db.prepare_cached(insert).map_err(failure)?;
    let mut frame = Vec::new();
    for (ordinal, (header, bytes)) in record_frames::frames(body, cap).enumerate() {
        let ordinal = i64::try_from(ordinal).map_err(|_| super::conflict())?;
        frame.clear();
        frame.extend_from_slice(&header);
        frame.extend_from_slice(bytes);
        insert
            .execute(params![id, ordinal, &frame])
            .map_err(failure)?;
    }
    Ok(())
}

pub(super) fn read(db: &Connection, kind: Kind, id: &str, body: Vec<u8>) -> Result<Vec<u8>, Error> {
    let Some(size) = framed_size(&body)? else {
        return Ok(body);
    };
    let query = match kind {
        Kind::Session => {
            "SELECT ordinal, CASE WHEN length(body)<=?2 THEN body END FROM directory_session_fragments WHERE id=?1 ORDER BY ordinal"
        }
        Kind::Operation => {
            "SELECT ordinal, CASE WHEN length(body)<=?2 THEN body END FROM directory_operation_fragments WHERE id=?1 ORDER BY ordinal"
        }
    };
    let mut statement = db.prepare_cached(query).map_err(failure)?;
    let rows = statement
        .query(params![id, record_frames::SQLITE_FRAME_BYTES as i64])
        .map_err(failure)?;
    resolve(rows, size)
}

pub(super) fn read_journal_cursor(
    db: &Connection,
    session_id: &str,
    body: Vec<u8>,
) -> Result<Vec<u8>, Error> {
    let Some(size) = framed_size(&body)? else {
        return Ok(body);
    };
    let mut statement = db.prepare_cached("SELECT ordinal, CASE WHEN length(body)<=?2 THEN body END FROM journal_record_fragments WHERE session_id=?1 AND kind='cursor' AND record_id='' ORDER BY ordinal").map_err(failure)?;
    let rows = statement
        .query(params![
            session_id,
            record_frames::SQLITE_FRAME_BYTES as i64
        ])
        .map_err(failure)?;
    resolve(rows, size)
}

fn framed_size(body: &[u8]) -> Result<Option<usize>, Error> {
    let Some(size) = body.strip_prefix(record_frames::MAGIC) else {
        return Ok(None);
    };
    let size = u64::from_be_bytes(size.try_into().map_err(|_| invalid())?);
    let size = usize::try_from(size).map_err(|_| invalid())?;
    if size == 0 {
        return Err(invalid());
    }
    Ok(Some(size))
}

fn resolve(rows: rusqlite::Rows<'_>, size: usize) -> Result<Vec<u8>, Error> {
    let body = record_frames::read(record_frames::FragmentRows::new(rows), size)?;
    if body.len() != size {
        return Err(invalid());
    }
    Ok(body)
}

fn invalid() -> Error {
    Error::protocol("invalid SQLite storage fragment descriptor")
}
