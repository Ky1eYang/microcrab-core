//! Shared temp-file creation, fsync, atomic rename, and orphan cleanup on failure.
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

struct TempGuard(PathBuf);

impl Drop for TempGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[cfg(windows)]
fn is_transient_windows_lock(error: &io::Error) -> bool {
    matches!(error.kind(), io::ErrorKind::PermissionDenied)
        || matches!(error.raw_os_error(), Some(5 | 32 | 33))
}

#[cfg(windows)]
fn rename_atomic(source: &Path, destination: &Path) -> io::Result<()> {
    for attempt in 0..8 {
        match fs::rename(source, destination) {
            Ok(()) => return Ok(()),
            Err(error) if is_transient_windows_lock(&error) && attempt < 7 => {
                std::thread::sleep(std::time::Duration::from_millis(2 * (attempt + 1)));
            }
            Err(error) => return Err(error),
        }
    }
    unreachable!("bounded retry always returns")
}

#[cfg(not(windows))]
fn rename_atomic(source: &Path, destination: &Path) -> io::Result<()> {
    fs::rename(source, destination)
}

/// Read file bytes with bounded retry for transient Windows sharing/access locks.
pub(crate) fn read_file(path: &Path) -> io::Result<Vec<u8>> {
    #[cfg(windows)]
    {
        for attempt in 0..8 {
            match fs::read(path) {
                Ok(bytes) => return Ok(bytes),
                Err(error) if is_transient_windows_lock(&error) && attempt < 7 => {
                    std::thread::sleep(std::time::Duration::from_millis(2 * (attempt + 1)));
                }
                Err(error) => return Err(error),
            }
        }
        unreachable!("bounded retry always returns")
    }
    #[cfg(not(windows))]
    {
        fs::read(path)
    }
}

/// Create a new sibling temporary file (mode `0600` on Unix when `restrict_mode`),
/// write and `sync_all`, rename into `destination`, and optionally `sync_all` parent dir.
pub(crate) fn write_atomic(
    destination: &Path,
    temp_path: PathBuf,
    bytes: &[u8],
    restrict_mode: bool,
    sync_parent: bool,
    on_before_rename: impl FnOnce(),
) -> io::Result<()> {
    let _guard = TempGuard(temp_path.clone());
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if restrict_mode {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = restrict_mode;
    let mut file = options.open(&temp_path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    on_before_rename();
    rename_atomic(&temp_path, destination)?;
    #[cfg(unix)]
    if sync_parent
        && let Some(parent) = destination.parent()
    {
        fs::File::open(parent)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = sync_parent;
    Ok(())
}
