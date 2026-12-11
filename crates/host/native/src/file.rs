//! Bounded byte read honoring only caller max_bytes and ordinary-file policy.
use microcrab_host_api::ToolError;
use std::{
    io::Read,
    path::{Path, PathBuf},
};
use tokio_util::sync::CancellationToken;

pub(crate) fn read(
    root: &Path,
    path: PathBuf,
    max_bytes: usize,
    token: &CancellationToken,
) -> Result<Vec<u8>, ToolError> {
    crate::paths::cancelled(token)?;
    if max_bytes == 0 {
        return Err(ToolError::invalid_request(
            "file byte budget must be positive",
        ));
    }
    let path = crate::paths::admit(root, &path)?;
    let mut file = crate::workspace::open_regular(&path)?;
    if file.metadata()?.len() > max_bytes as u64 {
        return Err(ToolError::FileLimit);
    }
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        crate::paths::cancelled(token)?;
        let remaining_plus_one = max_bytes.saturating_sub(bytes.len()).saturating_add(1);
        let count = file.read(&mut buffer[..remaining_plus_one.min(8192)])?;
        if count == 0 {
            break;
        }
        bytes.extend_from_slice(&buffer[..count]);
        if bytes.len() > max_bytes {
            return Err(ToolError::FileLimit);
        }
    }
    Ok(bytes)
}
