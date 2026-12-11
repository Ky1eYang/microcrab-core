//! Per-owner JSON file Teamwork persistence with exclusive writer state and atomic swap.
use super::{TeamworkRecord, TeamworkStore, conflict, valid_teamwork_id, validate_identity};
use async_trait::async_trait;
use microcrab_session::Error;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

#[derive(Clone)]
pub struct FileTeamworkStore {
    state: Arc<Mutex<State>>,
}

struct State {
    root: PathBuf,
    _lock: Option<File>,
    by_owner: BTreeMap<String, BTreeMap<String, TeamworkRecord>>,
}

fn owner_file_path(root: &Path, owner: &str) -> PathBuf {
    let digest: String = Sha256::digest(owner.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    root.join("owners").join(digest).join("teamworks.json")
}

fn persist_owner_records(
    root: &Path,
    owner: &str,
    records: &BTreeMap<String, TeamworkRecord>,
) -> Result<(), Error> {
    let path = owner_file_path(root, owner);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let list: Vec<&TeamworkRecord> = records.values().collect();
    let bytes = serde_json::to_vec_pretty(&list)?;
    let temp = path.with_extension(format!("tmp-{}", uuid::Uuid::new_v4()));
    crate::fs_atomic::write_atomic(&path, temp, &bytes, true, true, || {})?;
    Ok(())
}

impl FileTeamworkStore {
    pub async fn open(root: impl AsRef<Path>) -> Result<Self, Error> {
        let root = root.as_ref().to_owned();
        let state = tokio::task::spawn_blocking(move || {
            std::fs::create_dir_all(&root)?;
            let lock = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(root.join("writer.lock"))?;
            lock.try_lock().map_err(|e| {
                Error::protocol_with_private_reason(
                    "teamwork writer lock unavailable",
                    e.to_string(),
                )
            })?;
            let mut by_owner: BTreeMap<String, BTreeMap<String, TeamworkRecord>> = BTreeMap::new();
            let owners_dir = root.join("owners");
            if owners_dir.try_exists()? {
                for entry in std::fs::read_dir(&owners_dir)? {
                    let entry = entry?;
                    let file_path = entry.path().join("teamworks.json");
                    if !file_path.try_exists()? {
                        continue;
                    }
                    let bytes = crate::fs_atomic::read_file(&file_path)?;
                    let loaded: Vec<TeamworkRecord> = serde_json::from_slice(&bytes)?;
                    for record in loaded {
                        record.validate()?;
                        by_owner
                            .entry(record.owner.clone())
                            .or_default()
                            .insert(record.id.clone(), record);
                    }
                }
            }
            Ok::<_, Error>(State {
                root,
                _lock: Some(lock),
                by_owner,
            })
        })
        .await
        .map_err(|_| Error::config("teamwork file store open worker failed"))??;
        Ok(Self {
            state: Arc::new(Mutex::new(state)),
        })
    }

    async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut State) -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Error> {
        let state = self.state.clone();
        tokio::task::spawn_blocking(move || {
            let mut state = state.lock().map_err(|_| conflict())?;
            if state._lock.is_none() {
                return Err(Error::Closed);
            }
            f(&mut state)
        })
        .await
        .map_err(|_| Error::config("teamwork file store worker failed"))?
    }
}

#[async_trait]
impl TeamworkStore for FileTeamworkStore {
    async fn list(&self, owner: &str) -> Result<Vec<TeamworkRecord>, Error> {
        validate_identity("owner", owner, 1024)?;
        let owner = owner.to_owned();
        self.run(move |s| {
            Ok(s.by_owner
                .get(&owner)
                .map(|map| map.values().cloned().collect())
                .unwrap_or_default())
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
        self.run(move |s| Ok(s.by_owner.get(&owner).and_then(|map| map.get(&id).cloned())))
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
        self.run(move |s| {
            Ok(s.by_owner.get(&owner).and_then(|map| {
                map.values()
                    .find(|record| record.teamwork_session_id == session_id)
                    .cloned()
            }))
        })
        .await
    }

    async fn create(&self, record: TeamworkRecord) -> Result<TeamworkRecord, Error> {
        record.validate()?;
        if record.revision != 1 {
            return Err(Error::config("new teamwork must start at revision 1"));
        }
        self.run(move |s| {
            let mut next_map = s
                .by_owner
                .get(&record.owner)
                .cloned()
                .unwrap_or_default();
            if next_map.contains_key(&record.id)
                || next_map
                    .values()
                    .any(|existing| existing.teamwork_session_id == record.teamwork_session_id)
            {
                return Err(conflict());
            }
            next_map.insert(record.id.clone(), record.clone());
            persist_owner_records(&s.root, &record.owner, &next_map)?;
            s.by_owner.insert(record.owner.clone(), next_map);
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
        if record.owner != owner {
            return Err(conflict());
        }
        let owner = owner.to_owned();
        self.run(move |s| {
            let mut next_map = s.by_owner.get(&owner).cloned().unwrap_or_default();
            let Some(current) = next_map.get(&record.id) else {
                return Err(conflict());
            };
            if current.revision != expected_revision
                || expected_revision.checked_add(1) != Some(record.revision)
            {
                return Err(conflict());
            }
            next_map.insert(record.id.clone(), record.clone());
            persist_owner_records(&s.root, &owner, &next_map)?;
            s.by_owner.insert(owner, next_map);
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
        self.run(move |s| {
            let Some(mut next_map) = s.by_owner.get(&owner).cloned() else {
                return Ok(false);
            };
            if next_map.remove(&id).is_none() {
                return Ok(false);
            }
            persist_owner_records(&s.root, &owner, &next_map)?;
            if next_map.is_empty() {
                s.by_owner.remove(&owner);
            } else {
                s.by_owner.insert(owner, next_map);
            }
            Ok(true)
        })
        .await
    }

    async fn close(&self) -> Result<(), Error> {
        let state = self.state.clone();
        tokio::task::spawn_blocking(move || {
            let mut state = state.lock().map_err(|_| conflict())?;
            state._lock.take();
            state.by_owner.clear();
            Ok(())
        })
        .await
        .map_err(|_| Error::config("teamwork file store close worker failed"))?
    }
}
