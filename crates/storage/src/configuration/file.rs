//! Exclusive file writer; blocking publication survives cancellation of an HTTP waiter.
use super::{Configuration, ConfigurationRecord, conflict, next, validate};
use async_trait::async_trait;
use microcrab_session::Error;
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
#[derive(Clone)]
pub struct FileConfiguration {
    state: Arc<Mutex<State>>,
}
struct State {
    root: PathBuf,
    _lock: Option<File>,
    records: BTreeMap<(String, String, String), ConfigurationRecord>,
    writable: bool,
}
impl FileConfiguration {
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
                    "configuration writer lock unavailable",
                    e.to_string(),
                )
            })?;
            let path = root.join("records.json");
            let mut records = BTreeMap::new();
            if path.try_exists()? {
                let bytes = std::fs::read(&path)?;
                let loaded: Vec<ConfigurationRecord> = serde_json::from_slice(&bytes)?;
                for r in loaded {
                    validate(&r.owner, &r.kind, &r.target, &r.value)?;
                    if r.revision == 0
                        || records
                            .insert((r.owner.clone(), r.kind.clone(), r.target.clone()), r)
                            .is_some()
                    {
                        return Err(conflict());
                    }
                }
            }
            for r in crate::wal::read_frames::<ConfigurationRecord>(
                &root.join("records.wal"),
                &[],
                crate::wal::Replay::RepairTail,
            )? {
                validate(&r.owner, &r.kind, &r.target, &r.value)?;
                let key = (r.owner.clone(), r.kind.clone(), r.target.clone());
                let previous = records.get(&key).map_or(0, |record| record.revision);
                if previous.checked_add(1) != Some(r.revision) {
                    return Err(conflict());
                }
                records.insert(key, r);
            }
            Ok::<_, Error>(State {
                root,
                _lock: Some(lock),
                records,
                writable: true,
            })
        })
        .await
        .map_err(|_| Error::config("configuration open worker failed"))??;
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
        .map_err(|_| Error::config("configuration worker failed"))?
    }
}
#[async_trait]
impl Configuration for FileConfiguration {
    async fn close(&self) -> Result<(), Error> {
        let state = self.state.clone();
        tokio::task::spawn_blocking(move || {
            let mut state = state.lock().map_err(|_| conflict())?;
            state._lock.take();
            state.records.clear();
            Ok(())
        })
        .await
        .map_err(|_| Error::config("configuration close worker failed"))?
    }

    async fn get(
        &self,
        owner: &str,
        kind: &str,
        target: &str,
    ) -> Result<Option<ConfigurationRecord>, Error> {
        validate(owner, kind, target, &None)?;
        let key = (owner.to_owned(), kind.to_owned(), target.to_owned());
        self.run(move |s| Ok(s.records.get(&key).cloned())).await
    }
    async fn list(&self, owner: &str, kind: &str) -> Result<Vec<ConfigurationRecord>, Error> {
        validate(owner, kind, "list", &None)?;
        let (owner, kind) = (owner.to_owned(), kind.to_owned());
        self.run(move |s| {
            let start = (owner.clone(), kind.clone(), String::new());
            Ok(s.records
                .range(start..)
                .take_while(|((o, k, _), _)| o == &owner && k == &kind)
                .filter(|(_, r)| r.value.is_some())
                .map(|(_, r)| r.clone())
                .collect())
        })
        .await
    }
    async fn compare_exchange(
        &self,
        owner: &str,
        kind: &str,
        target: &str,
        expected_revision: u64,
        value: Option<Value>,
    ) -> Result<ConfigurationRecord, Error> {
        validate(owner, kind, target, &value)?;
        let key = (owner.to_owned(), kind.to_owned(), target.to_owned());
        self.run(move |s| {
            if !s.writable {
                return Err(Error::config(
                    "configuration store quarantined after ambiguous publication; reopen before writing",
                ));
            }
            let record = next(
                &key.0,
                &key.1,
                &key.2,
                expected_revision,
                s.records.get(&key),
                value,
            )?;
            if let Err(err) = crate::wal::append_frame(&s.root.join("records.wal"), &record) {
                s.writable = false;
                return Err(err);
            }
            s.records.insert(key, record.clone());
            Ok(record)
        })
        .await
    }
}
