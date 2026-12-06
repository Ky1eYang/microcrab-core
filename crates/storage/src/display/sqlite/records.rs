//! Physical SQLite rows for canonical Display record and graph bytes.
use super::{DisplayScope, failure, sql_failure};
use crate::record_frames::{self, MAGIC, SQLITE_FRAME_BYTES};
use microcrab_session::Error;
use rusqlite::{Connection, params};

pub(super) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS display_record_fragments(
    owner TEXT NOT NULL,root_session TEXT NOT NULL,session TEXT NOT NULL,
    kind TEXT NOT NULL,record_key TEXT NOT NULL,ordinal INTEGER NOT NULL,body BLOB NOT NULL,
    PRIMARY KEY(owner,root_session,session,kind,record_key,ordinal),
    FOREIGN KEY(owner,root_session,session) REFERENCES display_streams(owner,root_session,session) ON DELETE CASCADE);";

pub(super) struct Records<'a> {
    pub(super) connection: &'a Connection,
    pub(super) scope: &'a DisplayScope,
}

impl Records<'_> {
    pub(super) fn remove(&self, kind: &str, key: &str) -> Result<(), Error> {
        self.connection.execute(
            "DELETE FROM display_record_fragments WHERE owner=?1 AND root_session=?2 AND session=?3 AND kind=?4 AND record_key=?5",
            params![self.scope.owner,self.scope.root_session,self.scope.session,kind,key],
        ).map_err(sql_failure)?;
        Ok(())
    }

    pub(super) fn write(
        &self,
        kind: &str,
        key: &str,
        bytes: Vec<u8>,
        cap: usize,
    ) -> Result<Vec<u8>, Error> {
        let cap = cap.min(SQLITE_FRAME_BYTES);
        self.remove(kind, key)?;
        if bytes.len() <= cap {
            return Ok(bytes);
        }
        let mut marker = MAGIC.to_vec();
        marker.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        let mut insert = self.connection.prepare_cached(
            "INSERT INTO display_record_fragments(owner,root_session,session,kind,record_key,ordinal,body) VALUES(?1,?2,?3,?4,?5,?6,?7)",
        ).map_err(sql_failure)?;
        let mut frame = Vec::new();
        for (ordinal, (header, payload)) in record_frames::frames(&bytes, cap).enumerate() {
            let ordinal = i64::try_from(ordinal)
                .map_err(|_| failure("display fragment ordinal exceeds SQLite integer"))?;
            frame.clear();
            frame.extend_from_slice(&header);
            frame.extend_from_slice(payload);
            insert
                .execute(params![
                    self.scope.owner,
                    self.scope.root_session,
                    self.scope.session,
                    kind,
                    key,
                    ordinal,
                    &frame
                ])
                .map_err(sql_failure)?;
        }
        Ok(marker)
    }

    pub(super) fn read(&self, kind: &str, key: &str, bytes: Vec<u8>) -> Result<Vec<u8>, Error> {
        let Some(size) = bytes.strip_prefix(MAGIC) else {
            return Ok(bytes);
        };
        let size = u64::from_be_bytes(size.try_into().map_err(|_| invalid())?);
        let size = usize::try_from(size).map_err(|_| invalid())?;
        if size == 0 {
            return Err(invalid());
        }
        let mut statement = self.connection.prepare_cached(
            "SELECT ordinal, CASE WHEN length(body)<=?6 THEN body END FROM display_record_fragments WHERE owner=?1 AND root_session=?2 AND session=?3 AND kind=?4 AND record_key=?5 ORDER BY ordinal",
        ).map_err(sql_failure)?;
        let rows = statement
            .query(params![
                self.scope.owner,
                self.scope.root_session,
                self.scope.session,
                kind,
                key,
                SQLITE_FRAME_BYTES as i64
            ])
            .map_err(sql_failure)?;
        let bytes = record_frames::read(record_frames::FragmentRows::new(rows), size)?;
        if bytes.len() != size {
            return Err(invalid());
        }
        Ok(bytes)
    }
}

fn invalid() -> Error {
    Error::protocol("invalid SQLite Display fragment descriptor")
}
