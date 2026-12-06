//! Exact scope-qualified rows and immediate transactions. The in-process owner
//! lease is held through writes and joined by the audit root purge fence.
use super::{DialogueReplyScope, invalid, uncertain_write, validate_max_frame_bytes};
use crate::record_frames::{self, FragmentRows, MAGIC, SQLITE_FRAME_BYTES};
use crate::sqlite::{failure, open};
use async_trait::async_trait;
use microcrab_session::{
    Error,
    state::communication::{
        AgentId,
        reply::{
            DialogueAdmissionKey, DialogueReplyMutation, DialogueReplyStore, DurableDialogueReply,
            ReplyWrite,
        },
    },
};
use rusqlite::{
    Connection, OptionalExtension, Transaction, TransactionBehavior, params,
};
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{Arc, Condvar, Mutex, OnceLock},
};
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct RootKey {
    db: PathBuf,
    owner: String,
    root_session: String,
}
impl RootKey {
    fn from_scope(db: PathBuf, scope: &DialogueReplyScope) -> Self {
        Self {
            db,
            owner: scope.owner.clone(),
            root_session: scope.root_session.clone(),
        }
    }
}

#[derive(Default)]
struct Admission {
    writers: Vec<(PathBuf, DialogueReplyScope)>,
    uncertain: HashSet<(PathBuf, DialogueReplyScope)>,
    active_ops: HashMap<RootKey, usize>,
    purging: HashSet<RootKey>,
}
struct Coordinator {
    state: Mutex<Admission>,
    cv: Condvar,
}
static ADMISSION: OnceLock<Coordinator> = OnceLock::new();
fn coordinator() -> &'static Coordinator {
    ADMISSION.get_or_init(|| Coordinator {
        state: Mutex::new(Admission::default()),
        cv: Condvar::new(),
    })
}
fn admission() -> &'static Mutex<Admission> {
    &coordinator().state
}

struct ScopeOpGuard {
    key: RootKey,
}
impl ScopeOpGuard {
    fn acquire(key: RootKey) -> Result<Self, Error> {
        let coord = coordinator();
        let mut held = coord.state.lock().map_err(|_| invalid())?;
        while held.purging.contains(&key) {
            held = coord.cv.wait(held).map_err(|_| invalid())?;
        }
        *held.active_ops.entry(key.clone()).or_insert(0) += 1;
        Ok(Self { key })
    }
}
impl Drop for ScopeOpGuard {
    fn drop(&mut self) {
        let coord = coordinator();
        let mut held = coord.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = held.active_ops.get_mut(&self.key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                held.active_ops.remove(&self.key);
            }
        }
        coord.cv.notify_all();
    }
}

#[cfg(test)]
static FAIL_AFTER_COMMIT: OnceLock<Mutex<Option<Uuid>>> = OnceLock::new();
#[cfg(test)]
pub(super) fn fail_after_commit(id: Uuid) {
    *FAIL_AFTER_COMMIT
        .get_or_init(Mutex::default)
        .lock()
        .unwrap() = Some(id);
}

pub(crate) struct RootPurgeGuard {
    key: RootKey,
}
impl RootPurgeGuard {
    pub(crate) fn acquire(path: &Path, owner: &str, root: &str) -> Result<Self, Error> {
        let key = RootKey {
            db: path.to_path_buf(),
            owner: owner.to_owned(),
            root_session: root.to_owned(),
        };
        let coord = coordinator();
        let mut held = coord.state.lock().map_err(|_| invalid())?;
        loop {
            if held
                .writers
                .iter()
                .any(|(db, scope)| db == path && scope.owner == owner && scope.root_session == root)
            {
                return Err(Error::config(
                    "private dialogue reply scope still has a writer",
                ));
            }
            let busy = held.active_ops.get(&key).copied().unwrap_or(0) > 0
                || held.purging.contains(&key);
            if !busy {
                held.purging.insert(key.clone());
                return Ok(Self { key });
            }
            held = coord.cv.wait(held).map_err(|_| invalid())?;
        }
    }
    pub(crate) fn acknowledge_purge(&mut self, path: &Path, owner: &str, root: &str) {
        let mut held = admission()
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        held.uncertain
            .retain(|(db, scope)| db != path || scope.owner != owner || scope.root_session != root);
    }

    pub(crate) fn delete(
        &self,
        tx: &Transaction<'_>,
        owner: &str,
        root: &str,
    ) -> Result<(), Error> {
        if table_exists(tx, "dialogue_reply_scopes")? {
            tx.execute(
                "DELETE FROM dialogue_reply_scopes WHERE owner=?1 AND root_session=?2",
                params![owner, root],
            )
            .map_err(failure)?;
        }
        Ok(())
    }
}
impl Drop for RootPurgeGuard {
    fn drop(&mut self) {
        let coord = coordinator();
        let mut held = coord.state.lock().unwrap_or_else(|e| e.into_inner());
        held.purging.remove(&self.key);
        coord.cv.notify_all();
    }
}

struct Lease(PathBuf, DialogueReplyScope);
impl Drop for Lease {
    fn drop(&mut self) {
        admission()
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .writers
            .retain(|(path, scope)| path != &self.0 || scope != &self.1);
    }
}
struct Writer {
    db: Connection,
    scope: DialogueReplyScope,
    root_key: RootKey,
    lease: Lease,
    max_frame_bytes: usize,
}
pub struct SqliteDialogueReplies(Arc<Mutex<Writer>>);

impl SqliteDialogueReplies {
    pub async fn open(path: impl AsRef<Path>, scope: DialogueReplyScope) -> Result<Self, Error> {
        Self::open_with_max_frame_bytes(
            path,
            scope,
            microcrab_protocol::application::MAX_FRAME_BYTES,
        )
        .await
    }

    pub async fn open_with_max_frame_bytes(
        path: impl AsRef<Path>,
        scope: DialogueReplyScope,
        max_frame_bytes: usize,
    ) -> Result<Self, Error> {
        validate_max_frame_bytes(max_frame_bytes)?;
        let path = path.as_ref().to_owned();
        worker(move || {
            let mut db = open(&path, "dialogue_replies")?;
            let path = path.canonicalize()?;
            let root_key = RootKey::from_scope(path.clone(), &scope);
            let _scoped = ScopeOpGuard::acquire(root_key.clone())?;
            {
                let held = admission().lock().map_err(|_| invalid())?;
                if held.writers.iter().any(|(db, existing)| db == &path && existing.session == scope.session) {
                    return Err(Error::config("private dialogue reply scope already has a writer"));
                }
            }
            schema(&db)?;
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(failure)?;
            tx.execute("INSERT OR IGNORE INTO dialogue_reply_scopes(session,owner,root_session,agent_id) VALUES(?1,?2,?3,?4)", params![scope.session, scope.owner, scope.root_session, scope.agent_id.as_str()]).map_err(failure)?;
            if !verify_scope(&tx, &scope)? { return Err(invalid()); }
            tx.commit().map_err(failure)?;
            let mut held = admission().lock().map_err(|_| invalid())?;
            if held.writers.iter().any(|(db, existing)| db == &path && existing.session == scope.session) {
                return Err(Error::config("private dialogue reply scope already has a writer"));
            }
            held.uncertain.remove(&(path.clone(), scope.clone()));
            held.writers.push((path.clone(), scope.clone()));
            Ok(Self(Arc::new(Mutex::new(Writer { db, root_key, lease: Lease(path, scope.clone()), scope, max_frame_bytes }))))
        }).await
    }

    pub async fn inspect(
        path: impl AsRef<Path>,
        scope: DialogueReplyScope,
        key: &DialogueAdmissionKey,
    ) -> Result<Option<DurableDialogueReply>, Error> {
        let path = path.as_ref().to_owned();
        let key = key.clone();
        worker(move || {
            if !path.try_exists()? {
                return Ok(None);
            }
            let path = path.canonicalize()?;
            let root_key = RootKey::from_scope(path.clone(), &scope);
            let _scoped = ScopeOpGuard::acquire(root_key)?;
            {
                let held = admission().lock().map_err(|_| invalid())?;
                if held.uncertain.contains(&(path.clone(), scope.clone())) {
                    return Err(invalid());
                }
            }
            let Some(mut db) = crate::sqlite::open_read_only(&path)? else {
                return Ok(None);
            };
            let tx = db
                .transaction_with_behavior(TransactionBehavior::Deferred)
                .map_err(failure)?;
            if !table_exists(&tx, "dialogue_reply_scopes")? || !verify_scope(&tx, &scope)? {
                return Ok(None);
            }
            load_record(&tx, &scope, &key)
        })
        .await
    }
}

#[async_trait]
impl DialogueReplyStore for SqliteDialogueReplies {
    async fn load(
        &self,
        agent_id: &AgentId,
        key: &DialogueAdmissionKey,
    ) -> Result<Option<DurableDialogueReply>, Error> {
        let writer = self.0.clone();
        let key = key.clone();
        let agent_id = agent_id.clone();
        worker(move || {
            let mut writer = writer.lock().map_err(|_| invalid())?;
            if writer.scope.agent_id() != &agent_id {
                return Err(invalid());
            }
            let address = (writer.lease.0.clone(), writer.scope.clone());
            let _scoped = ScopeOpGuard::acquire(writer.root_key.clone())?;
            {
                let held = admission().lock().map_err(|_| invalid())?;
                if held.uncertain.contains(&address) {
                    return Err(invalid());
                }
            }
            let scope = writer.scope.clone();
            let tx = writer
                .db
                .transaction_with_behavior(TransactionBehavior::Deferred)
                .map_err(failure)?;
            if !verify_scope(&tx, &scope)? {
                return Err(invalid());
            }
            load_record(&tx, &scope, &key)
        })
        .await
    }
    async fn apply(&self, mutation: DialogueReplyMutation) -> Result<ReplyWrite, Error> {
        let writer = self.0.clone();
        worker(move || {
            let mut writer = writer.lock().map_err(|_| invalid())?;
            if writer.scope.agent_id() != mutation.binding().agent_id() {
                return Err(invalid());
            }
            // Coordinate only against same-root purge without blocking unrelated sessions.
            let address = (writer.lease.0.clone(), writer.scope.clone());
            let _scoped = ScopeOpGuard::acquire(writer.root_key.clone())?;
            {
                let held = admission().lock().map_err(|_| invalid())?;
                if held.uncertain.contains(&address) {
                    return Err(invalid());
                }
            }
            let scope = writer.scope.clone();
            let max_frame_bytes = writer.max_frame_bytes;
            let tx = writer.db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(failure)?;
            if !verify_scope(&tx, &scope)? { return Err(invalid()); }
            let id = mutation.binding().admission().id();
            let previous = read(&tx, &scope, id)?;
            let outcome = mutation.apply(previous.as_ref())?;
            if let ReplyWrite::Applied(record) = &outcome {
                let bytes = record.storage_bytes()?;
                store(&tx, &scope, id, &bytes, max_frame_bytes)?;
                if let Err(error) = tx.commit() {
                    admission().lock().map_err(|_| invalid())?.uncertain.insert(address.clone());
                    return Err(uncertain_write(failure(error)));
                }
                #[cfg(test)]
                if let Some(slot) = FAIL_AFTER_COMMIT.get() {
                    let mut target = slot.lock().map_err(|_| invalid())?;
                    if target.as_ref() == Some(&id) {
                        target.take();
                        admission().lock().map_err(|_| invalid())?.uncertain.insert(address);
                        return Err(uncertain_write(Error::lifecycle("injected lost SQLite reply acknowledgement")));
                    }
                }
            }
            Ok(outcome)
        }).await
    }
}

fn schema(db: &Connection) -> Result<(), Error> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS dialogue_reply_scopes(
        session TEXT PRIMARY KEY, owner TEXT NOT NULL, root_session TEXT NOT NULL, agent_id TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS dialogue_reply_scope_owner ON dialogue_reply_scopes(owner,root_session);
        CREATE TABLE IF NOT EXISTS dialogue_reply_records(
        session TEXT NOT NULL REFERENCES dialogue_reply_scopes(session) ON DELETE CASCADE,
        id BLOB NOT NULL CHECK(length(id)=16), body BLOB NOT NULL,
        PRIMARY KEY(session,id));
         CREATE TABLE IF NOT EXISTS dialogue_reply_fragments(
         session TEXT NOT NULL, id BLOB NOT NULL, ordinal INTEGER NOT NULL, body BLOB NOT NULL,
         PRIMARY KEY(session,id,ordinal),
         FOREIGN KEY(session,id) REFERENCES dialogue_reply_records(session,id) ON DELETE CASCADE);").map_err(failure)
}
fn table_exists(db: &Connection, name: &str) -> Result<bool, Error> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
        [name],
        |row| row.get(0),
    )
    .map_err(failure)
}
fn verify_scope(db: &Connection, scope: &DialogueReplyScope) -> Result<bool, Error> {
    let matches: Option<bool> = db.query_row("SELECT owner=?2 AND root_session=?3 AND agent_id=?4 FROM dialogue_reply_scopes WHERE session=?1", params![scope.session, scope.owner, scope.root_session, scope.agent_id.as_str()], |row| row.get(0)).optional().map_err(failure)?;
    match matches {
        None => Ok(false),
        Some(true) => Ok(true),
        Some(false) => Err(invalid()),
    }
}
fn store(
    tx: &Transaction<'_>,
    scope: &DialogueReplyScope,
    id: Uuid,
    bytes: &[u8],
    max_frame_bytes: usize,
) -> Result<(), Error> {
    let max_frame_bytes = max_frame_bytes.min(SQLITE_FRAME_BYTES);
    let marker = (bytes.len() > max_frame_bytes).then(|| {
        let mut marker = MAGIC.to_vec();
        marker.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        marker
    });
    let id = id.as_bytes().as_slice();
    tx.execute(
        "INSERT INTO dialogue_reply_records(session,id,body) VALUES(?1,?2,?3) ON CONFLICT(session,id) DO UPDATE SET body=excluded.body",
        params![scope.session, id, marker.as_deref().unwrap_or(bytes)],
    ).map_err(failure)?;
    tx.execute(
        "DELETE FROM dialogue_reply_fragments WHERE session=?1 AND id=?2",
        params![scope.session, id],
    )
    .map_err(failure)?;
    if marker.is_some() {
        let mut insert = tx
            .prepare_cached(
                "INSERT INTO dialogue_reply_fragments(session,id,ordinal,body) VALUES(?1,?2,?3,?4)",
            )
            .map_err(failure)?;
        let mut frame = Vec::new();
        for (ordinal, (header, payload)) in
            record_frames::frames(bytes, max_frame_bytes).enumerate()
        {
            let ordinal = i64::try_from(ordinal).map_err(|_| invalid())?;
            frame.clear();
            frame.extend_from_slice(&header);
            frame.extend_from_slice(payload);
            insert
                .execute(params![scope.session, id, ordinal, &frame])
                .map_err(failure)?;
        }
    }
    Ok(())
}

fn read(
    db: &Connection,
    scope: &DialogueReplyScope,
    id: Uuid,
) -> Result<Option<DurableDialogueReply>, Error> {
    let id = id.as_bytes().as_slice();
    let row: Option<Option<Vec<u8>>> = db.query_row(
        "SELECT CASE WHEN typeof(body)='blob' THEN body END FROM dialogue_reply_records WHERE session=?1 AND id=?2",
        params![scope.session, id], |row| row.get(0)
    ).optional().map_err(failure)?;
    let Some(body) = row else {
        return Ok(None);
    };
    let body = body.ok_or_else(invalid)?;
    let Some(length) = body.strip_prefix(MAGIC) else {
        return DurableDialogueReply::from_storage_bytes(&body).map(Some);
    };
    let length: [u8; 8] = length.try_into().map_err(|_| invalid())?;
    let length = usize::try_from(u64::from_be_bytes(length)).map_err(|_| invalid())?;
    if length == 0 {
        return Err(invalid());
    }
    let mut read = db.prepare_cached(
        "SELECT ordinal, CASE WHEN length(body)<=?3 THEN body END FROM dialogue_reply_fragments WHERE session=?1 AND id=?2 ORDER BY ordinal",
    ).map_err(failure)?;
    let rows = read
        .query(params![scope.session, id, SQLITE_FRAME_BYTES as i64])
        .map_err(failure)?;
    let bytes = record_frames::read(FragmentRows::new(rows), length)?;
    if bytes.len() != length {
        return Err(invalid());
    }
    DurableDialogueReply::from_storage_bytes(&bytes).map(Some)
}
fn load_record(
    db: &Connection,
    scope: &DialogueReplyScope,
    key: &DialogueAdmissionKey,
) -> Result<Option<DurableDialogueReply>, Error> {
    read(db, scope, key.id())?
        .map(|record| {
            record.validate_exact(scope.agent_id(), key)?;
            Ok(record)
        })
        .transpose()
}
async fn worker<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, Error> + Send + 'static,
) -> Result<T, Error> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| invalid())?
}
