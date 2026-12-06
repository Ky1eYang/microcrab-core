//! SQLite row storage for physically framed journal records.
use crate::record_frames::{self as framing, FragmentRows, MAGIC, SQLITE_FRAME_BYTES};
use crate::sqlite::failure;
use microcrab_session::Error;
use rusqlite::{Connection, OptionalExtension, params};

pub(super) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS journal_record_fragments (
    session_id TEXT NOT NULL, kind TEXT NOT NULL, record_id TEXT NOT NULL,
    ordinal INTEGER NOT NULL, body BLOB NOT NULL,
    PRIMARY KEY (session_id, kind, record_id, ordinal));";

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Node,
    Payload,
    Cursor,
    Navigation,
    Evidence,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Node => "node",
            Self::Payload => "payload",
            Self::Cursor => "cursor",
            Self::Navigation => "navigation",
            Self::Evidence => "evidence",
        }
    }
}

/// The ordinary row retains either legacy JSON or a small descriptor for its
/// separate ordered rows. The caller publishes this in the same transaction.
pub(super) fn store(
    connection: &Connection,
    session: &str,
    kind: Kind,
    id: &str,
    body: &[u8],
    cap: usize,
    replace: bool,
) -> Result<Option<Vec<u8>>, Error> {
    if replace {
        connection.execute(
            "DELETE FROM journal_record_fragments WHERE session_id=?1 AND kind=?2 AND record_id=?3",
            params![session, kind.name(), id],
        ).map_err(failure)?;
    }
    let cap = cap.min(SQLITE_FRAME_BYTES);
    if body.len() <= cap {
        return Ok(None);
    }
    let mut statement = connection.prepare_cached(
        "INSERT INTO journal_record_fragments(session_id,kind,record_id,ordinal,body) VALUES(?1,?2,?3,?4,?5)",
    ).map_err(failure)?;
    let mut frame = Vec::new();
    for (ordinal, (header, payload)) in framing::frames(body, cap).enumerate() {
        let ordinal = i64::try_from(ordinal).map_err(|_| invalid())?;
        frame.clear();
        frame.extend_from_slice(&header);
        frame.extend_from_slice(payload);
        statement
            .execute(params![session, kind.name(), id, ordinal, &frame])
            .map_err(failure)?;
    }
    let mut marker = MAGIC.to_vec();
    marker.extend_from_slice(&(body.len() as u64).to_be_bytes());
    Ok(Some(marker))
}

pub(super) fn logical_size(physical: i64, prefix: &[u8]) -> Result<usize, Error> {
    if let Some(marker) = prefix.strip_prefix(MAGIC) {
        if physical != (MAGIC.len() + 8) as i64 {
            return Err(invalid());
        }
        let length: [u8; 8] = marker.try_into().map_err(|_| invalid())?;
        let length = usize::try_from(u64::from_be_bytes(length)).map_err(|_| invalid())?;
        if length == 0 {
            return Err(invalid());
        }
        return Ok(length);
    }
    usize::try_from(physical).map_err(|_| invalid())
}

pub(super) fn load_immutable(
    connection: &Connection,
    session: &str,
    kind: Kind,
    id: &str,
    limit: usize,
) -> Result<Option<Vec<u8>>, Error> {
    let query = match kind {
        Kind::Node => {
            "SELECT length(body), substr(body,1,16), CASE WHEN length(body)<=?3 THEN body END FROM journal_nodes WHERE session_id=?1 AND id=?2"
        }
        Kind::Payload => {
            "SELECT length(body), substr(body,1,16), CASE WHEN length(body)<=?3 THEN body END FROM journal_blobs WHERE session_id=?1 AND id=?2"
        }
        _ => return Err(invalid()),
    };
    let row: Option<(i64, Vec<u8>, Option<Vec<u8>>)> = connection
        .query_row(
            query,
            params![
                session,
                id,
                i64::try_from(limit).unwrap_or(i64::MAX).max(16)
            ],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(failure)?;
    let Some((physical, prefix, body)) = row else {
        return Ok(None);
    };
    if logical_size(physical, &prefix)? > limit {
        return Err(Error::Limit(
            "journal inspection byte budget exceeded".into(),
        ));
    }
    let body = body.ok_or_else(invalid)?;
    resolve(connection, session, kind, id, body).map(Some)
}

pub(super) fn resolve(
    connection: &Connection,
    session: &str,
    kind: Kind,
    id: &str,
    body: Vec<u8>,
) -> Result<Vec<u8>, Error> {
    if !body.starts_with(MAGIC) {
        return Ok(body);
    }
    let size = logical_size(body.len() as i64, &body)?;
    read_fragments(connection, session, kind, id, size)
}

pub(super) fn read_fragments(
    connection: &Connection,
    session: &str,
    kind: Kind,
    id: &str,
    size: usize,
) -> Result<Vec<u8>, Error> {
    let mut statement = connection.prepare_cached(
        "SELECT ordinal, CASE WHEN length(body)<=?4 THEN body END FROM journal_record_fragments WHERE session_id=?1 AND kind=?2 AND record_id=?3 ORDER BY ordinal",
    ).map_err(failure)?;
    let rows = statement
        .query(params![session, kind.name(), id, SQLITE_FRAME_BYTES as i64])
        .map_err(failure)?;
    let bytes = framing::read(FragmentRows::new(rows), size)?;
    if bytes.len() != size {
        return Err(invalid());
    }
    Ok(bytes)
}

fn invalid() -> Error {
    Error::protocol("invalid SQLite journal fragment descriptor")
}
