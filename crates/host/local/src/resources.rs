//! Typed ownership for primitive resources. IDs are never reused across hosts;
//! the table is shared only by clones of one LocalHost. No public raw lookup or
//! downcast exists. Removing an entry closes its file after admitted I/O settles.
use microcrab_host_api::{
    filesystem::FileHandle,
    types::{ErrorCategory, HandleId, HostError, OpContext, Result},
};
use std::{
    collections::HashMap,
    fs::File,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio_util::sync::CancellationToken;

#[cfg(test)]
mod tests;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Default)]
pub(crate) struct HandleTable {
    files: Mutex<HashMap<FileHandle, Arc<Mutex<FileResource>>>>,
    temps: Mutex<HashMap<PathBuf, CancellationToken>>,
}

pub(crate) struct FileResource {
    pub(crate) file: Option<File>,
    pub(crate) path: PathBuf,
    pub(crate) owner: OpContext,
    pub(crate) readable: bool,
    pub(crate) writable: bool,
    pub(crate) append: bool,
    closed: CancellationToken,
}
impl Drop for FileResource {
    fn drop(&mut self) {
        self.file.take();
        self.closed.cancel();
    }
}

#[derive(Clone, Debug)]
pub(crate) struct FileAccess {
    pub(crate) readable: bool,
    pub(crate) writable: bool,
    pub(crate) append: bool,
    pub(crate) temp_cleanup_path: Option<PathBuf>,
}

impl Default for FileAccess {
    fn default() -> Self {
        Self {
            readable: true,
            writable: false,
            append: false,
            temp_cleanup_path: None,
        }
    }
}

fn lock_error() -> HostError {
    HostError::known(ErrorCategory::Io, "primitive file table lock poisoned")
}
fn missing() -> HostError {
    HostError::known(ErrorCategory::NotFound, "unknown or closed file handle")
}

impl HandleTable {
    #[cfg(test)]
    pub(crate) fn insert_file(
        self: &Arc<Self>,
        file: File,
        path: PathBuf,
        owner: OpContext,
    ) -> Result<FileHandle> {
        self.insert_file_with_access(file, path, owner, FileAccess::default())
    }

    pub(crate) fn insert_file_with_access(
        self: &Arc<Self>,
        file: File,
        path: PathBuf,
        owner: OpContext,
        access: FileAccess,
    ) -> Result<FileHandle> {
        owner.check()?;
        let closed = CancellationToken::new();
        let temp_path = access.temp_cleanup_path;
        let handle = {
            let mut entries = self.files.lock().map_err(|_| lock_error())?;
            let id = NEXT_ID
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
                .map_err(|_| {
                    HostError::known(ErrorCategory::Io, "primitive resource IDs exhausted")
                })?;
            let handle = FileHandle(HandleId(id));
            entries.insert(
                handle,
                Arc::new(Mutex::new(FileResource {
                    file: Some(file),
                    path,
                    owner: owner.clone(),
                    readable: access.readable,
                    writable: access.writable,
                    append: access.append,
                    closed: closed.clone(),
                })),
            );
            handle
        };
        if let Some(temp_path) = temp_path {
            let disarmed = CancellationToken::new();
            self.temps
                .lock()
                .map_err(|_| lock_error())?
                .insert(temp_path.clone(), disarmed.clone());
            let table = Arc::downgrade(self);
            let cancel_token = owner.cancel.clone();
            let deadline_at = owner.deadline;
            tokio::spawn(async move {
                let deadline = async {
                    match deadline_at {
                        Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
                        None => std::future::pending::<()>().await,
                    }
                };
                tokio::select! {
                    _ = disarmed.cancelled() => return,
                    _ = cancel_token.cancelled() => {},
                    _ = deadline => {},
                }
                if let Some(table) = table.upgrade() {
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = table.retire_file(handle);
                        if let Ok(mut temps) = table.temps.lock()
                            && temps.remove(&temp_path).is_some()
                        {
                            let _ = std::fs::remove_file(&temp_path);
                        }
                    })
                    .await;
                }
            });
        }
        let table = Arc::downgrade(self);
        tokio::spawn(async move {
            let deadline = async {
                match owner.deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                _ = closed.cancelled() => return,
                _ = owner.cancel.cancelled() => {},
                _ = deadline => {},
            }
            if let Some(table) = table.upgrade() {
                let _ = tokio::task::spawn_blocking(move || table.retire_file(handle)).await;
            }
        });
        Ok(handle)
    }

    pub(crate) fn file(
        &self,
        ctx: &OpContext,
        handle: FileHandle,
    ) -> Result<Arc<Mutex<FileResource>>> {
        let entry = self
            .files
            .lock()
            .map_err(|_| lock_error())?
            .get(&handle)
            .cloned()
            .ok_or_else(missing)?;
        {
            let resource = entry.lock().map_err(|_| lock_error())?;
            if resource.owner.principal != ctx.principal {
                return Err(HostError::known(
                    ErrorCategory::Permission,
                    "file handle belongs to another principal",
                ));
            }
            resource.owner.check()?;
        }
        Ok(entry)
    }

    pub(crate) fn disarm_temp(&self, path: &Path) {
        if let Ok(mut temps) = self.temps.lock()
            && let Some(token) = temps.remove(path)
        {
            token.cancel();
        }
    }

    pub(crate) fn close_file(&self, ctx: &OpContext, handle: FileHandle) -> Result<()> {
        let resource = self
            .files
            .lock()
            .map_err(|_| lock_error())?
            .get(&handle)
            .cloned()
            .ok_or_else(missing)?;
        if resource.lock().map_err(|_| lock_error())?.owner.principal != ctx.principal {
            return Err(HostError::known(
                ErrorCategory::Permission,
                "file handle belongs to another principal",
            ));
        }
        self.retire_file(handle)
    }

    fn retire_file(&self, handle: FileHandle) -> Result<()> {
        let resource = self
            .files
            .lock()
            .map_err(|_| lock_error())?
            .remove(&handle)
            .ok_or_else(missing)?;
        let mut resource = resource.lock().map_err(|_| lock_error())?;
        resource.file.take();
        resource.closed.cancel();
        Ok(())
    }
}
