//! SQLite Teamwork store with identical CAS and owner-isolation semantics.
use super::{TeamworkRecord, TeamworkStore, conflict, valid_teamwork_id, validate_identity};
use crate::sqlite::{failure, open};
use async_trait::async_trait;
use microcrab_session::Error;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::{
    path::Path,
    sync::{Arc, Mutex},
};

#[derive(Clone)]
pub struct SqliteTeamworkStore {
    state: Arc<Mutex<Option<Connection>>>,
}

impl SqliteTeamworkStore {
    pub async fn open(path: impl AsRef<Path>) -> Result<Self, Error> {
        let path = path.as_ref().to_owned();
        let connection = tokio::task::spawn_blocking(move || {
            let connection = open(&path, "teamwork")?;
            connection
                .execute_batch(
                    "CREATE TABLE IF NOT EXISTS teamworks(
                        owner TEXT NOT NULL,
                        id TEXT NOT NULL,
                        teamwork_session_id TEXT NOT NULL,
                        revision INTEGER NOT NULL,
                        payload TEXT NOT NULL,
                        PRIMARY KEY(owner, id),
                        UNIQUE(owner, teamwork_session_id)
                    );",
                )
                .map_err(failure)?;
            Ok::<_, Error>(connection)
        })
        .await
        .map_err(|_| Error::config("teamwork SQLite open worker failed"))??;
        Ok(Self {
            state: Arc::new(Mutex::new(Some(connection))),
        })
    }

    async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Connection) -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Error> {
        let state = self.state.clone();
        tokio::task::spawn_blocking(move || {
            let mut guard = state.lock().map_err(|_| conflict())?;
            f(guard.as_mut().ok_or(Error::Closed)?)
        })
        .await
        .map_err(|_| Error::config("teamwork SQLite worker failed"))?
    }
}

fn decode_row(owner: &str, payload: String) -> Result<TeamworkRecord, Error> {
    let record: TeamworkRecord = serde_json::from_str(&payload)?;
    record.validate()?;
    if record.owner != owner {
        return Err(conflict());
    }
    Ok(record)
}

#[async_trait]
impl TeamworkStore for SqliteTeamworkStore {
    async fn list(&self, owner: &str) -> Result<Vec<TeamworkRecord>, Error> {
        validate_identity("owner", owner, 1024)?;
        let owner = owner.to_owned();
        self.run(move |conn| {
            let mut stmt = conn
                .prepare("SELECT payload FROM teamworks WHERE owner=?1 ORDER BY id")
                .map_err(failure)?;
            let payloads = stmt
                .query_map(params![owner], |row| row.get::<_, String>(0))
                .map_err(failure)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(failure)?;
            payloads
                .into_iter()
                .map(|payload| decode_row(&owner, payload))
                .collect()
        })
        .await
    }

    async fn get(&self, owner: &str, id: &str) -> Result<Option<TeamworkRecord>, Error> {
        validate_identity("owner", owner, 1024)?;
        if !valid_teamwork_id(id) {
            return Ok(None);
        }
        let owner = owner.to_owned();
        let id = id.to_owned();
        self.run(move |conn| {
            let payload: Option<String> = conn
                .query_row(
                    "SELECT payload FROM teamworks WHERE owner=?1 AND id=?2",
                    params![owner, id],
                    |row| row.get(0),
                )
                .optional()
                .map_err(failure)?;
            payload
                .map(|payload| decode_row(&owner, payload))
                .transpose()
        })
        .await
    }

    async fn get_by_session(
        &self,
        owner: &str,
        session_id: &str,
    ) -> Result<Option<TeamworkRecord>, Error> {
        validate_identity("owner", owner, 1024)?;
        validate_identity("teamwork_session_id", session_id, 256)?;
        let owner = owner.to_owned();
        let session_id = session_id.to_owned();
        self.run(move |conn| {
            let payload: Option<String> = conn
                .query_row(
                    "SELECT payload FROM teamworks WHERE owner=?1 AND teamwork_session_id=?2",
                    params![owner, session_id],
                    |row| row.get(0),
                )
                .optional()
                .map_err(failure)?;
            payload
                .map(|payload| decode_row(&owner, payload))
                .transpose()
        })
        .await
    }

    async fn create(&self, record: TeamworkRecord) -> Result<TeamworkRecord, Error> {
        record.validate()?;
        if record.revision != 1 {
            return Err(Error::config("new teamwork must start at revision 1"));
        }
        let payload = serde_json::to_string(&record)?;
        self.run(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(failure)?;
            let inserted = tx
                .execute(
                    "INSERT OR IGNORE INTO teamworks(owner, id, teamwork_session_id, revision, payload) VALUES(?1, ?2, ?3, ?4, ?5)",
                    params![
                        record.owner,
                        record.id,
                        record.teamwork_session_id,
                        1_i64,
                        payload,
                    ],
                )
                .map_err(failure)?;
            if inserted != 1 {
                return Err(conflict());
            }
            tx.commit().map_err(failure)?;
            Ok(record)
        })
        .await
    }

    async fn replace(
        &self,
        owner: &str,
        expected_revision: u64,
        record: TeamworkRecord,
    ) -> Result<TeamworkRecord, Error> {
        validate_identity("owner", owner, 1024)?;
        record.validate()?;
        if record.owner != owner || expected_revision.checked_add(1) != Some(record.revision) {
            return Err(conflict());
        }
        let expected_i64 = i64::try_from(expected_revision).map_err(|_| conflict())?;
        let next_i64 = i64::try_from(record.revision).map_err(|_| conflict())?;
        let payload = serde_json::to_string(&record)?;
        let owner = owner.to_owned();
        self.run(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(failure)?;
            let updated = tx
                .execute(
                    "UPDATE teamworks SET revision=?4, teamwork_session_id=?5, payload=?6 WHERE owner=?1 AND id=?2 AND revision=?3",
                    params![
                        owner,
                        record.id,
                        expected_i64,
                        next_i64,
                        record.teamwork_session_id,
                        payload,
                    ],
                )
                .map_err(failure)?;
            if updated != 1 {
                return Err(conflict());
            }
            tx.commit().map_err(failure)?;
            Ok(record)
        })
        .await
    }

    async fn delete(&self, owner: &str, id: &str) -> Result<bool, Error> {
        validate_identity("owner", owner, 1024)?;
        if !valid_teamwork_id(id) {
            return Ok(false);
        }
        let owner = owner.to_owned();
        let id = id.to_owned();
        self.run(move |conn| {
            let deleted = conn
                .execute(
                    "DELETE FROM teamworks WHERE owner=?1 AND id=?2",
                    params![owner, id],
                )
                .map_err(failure)?;
            Ok(deleted > 0)
        })
        .await
    }

    async fn close(&self) -> Result<(), Error> {
        let state = self.state.clone();
        tokio::task::spawn_blocking(move || {
            let mut guard = state.lock().map_err(|_| conflict())?;
            guard.take();
            Ok(())
        })
        .await
        .map_err(|_| Error::config("teamwork SQLite close worker failed"))?
    }
}
