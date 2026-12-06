//! Backend-selected append-only consumption bytes. Creator owns Usage semantics.
#[cfg(feature = "storage-file")]
mod file;
#[cfg(feature = "storage-sqlite")]
mod sqlite;

#[cfg(feature = "storage-file")]
pub use file::{FileUsageStore, UsageCheckpoint};
#[cfg(feature = "storage-sqlite")]
pub use sqlite::SqliteUsageStore;

#[cfg(any(feature = "storage-file", feature = "storage-sqlite"))]
const DEFAULT_FRAME_BYTES: usize = microcrab_protocol::application::MAX_FRAME_BYTES;

#[cfg(any(feature = "storage-file", feature = "storage-sqlite"))]
fn validate_frame_bytes(cap: usize) -> Result<(), microcrab_session::Error> {
    if cap < crate::audit::MIN_MAX_FRAME_BYTES {
        return Err(microcrab_session::Error::config(
            "usage frame size is too small",
        ));
    }
    Ok(())
}

#[cfg(any(feature = "storage-file", feature = "storage-sqlite"))]
fn validate_line(bytes: &[u8]) -> Result<(), microcrab_session::Error> {
    if !bytes
        .strip_suffix(b"\n")
        .is_some_and(|body| !body.is_empty() && !body.contains(&b'\n'))
    {
        return Err(microcrab_session::Error::audit(
            "invalid canonical usage record boundary",
        ));
    }
    Ok(())
}
