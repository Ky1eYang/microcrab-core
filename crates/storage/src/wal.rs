//! SHA-256 framed append-only WAL for incremental file stores.
use microcrab_session::Error;
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::{self, BufReader, Read, Seek, Write},
    path::Path,
};

fn ordinary(path: &Path) -> Result<bool, Error> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Ok(true),
        Ok(_) => Err(Error::config("wal file is not an ordinary file")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn append_frame<T: Serialize>(path: &Path, item: &T) -> Result<(), Error> {
    let existed = ordinary(path)?;
    let payload = serde_json::to_vec(item)?;
    let len =
        u64::try_from(payload.len()).map_err(|_| Error::config("wal frame length exceeds u64"))?;
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(&len.to_le_bytes())?;
    file.write_all(&Sha256::digest(&payload))?;
    file.write_all(&payload)?;
    file.sync_all()?;
    #[cfg(unix)]
    if !existed && let Some(parent) = path.parent() {
        fs::File::open(parent)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = existed;
    Ok(())
}

#[derive(Clone, Copy)]
pub(crate) enum Replay {
    Inspect,
    /// The caller holds the exclusive writer lock across replay and subsequent appends.
    RepairTail,
}

pub(crate) fn read_frames<T: DeserializeOwned>(
    path: &Path,
    magic: &[u8],
    mode: Replay,
) -> Result<Vec<T>, Error> {
    if !ordinary(path)? {
        return Ok(Vec::new());
    }
    let file = OpenOptions::new()
        .read(true)
        .write(matches!(mode, Replay::RepairTail))
        .open(path)?;
    let file_len = file.metadata()?.len();
    let header_len = magic.len() as u64 + 40;
    let mut reader = BufReader::new(file);
    let mut out = Vec::new();
    loop {
        let offset = reader.stream_position()?;
        let remaining = file_len - offset;
        if remaining == 0 {
            return Ok(out);
        }
        for expected in magic
            .iter()
            .take(usize::try_from(remaining).unwrap_or(usize::MAX))
        {
            let mut byte = [0];
            reader.read_exact(&mut byte)?;
            if byte[0] != *expected {
                return Err(Error::config("WAL record magic mismatch"));
            }
        }
        if remaining >= header_len {
            let mut header = [0u8; 40];
            reader.read_exact(&mut header)?;
            let len = u64::from_le_bytes(header[..8].try_into().expect("8-byte length"));
            if len <= remaining - header_len {
                let mut payload = Vec::new();
                (&mut reader).take(len).read_to_end(&mut payload)?;
                if payload.len() as u64 != len {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
                }
                if Sha256::digest(&payload)[..] != header[8..] {
                    return Err(Error::protocol("WAL record checksum mismatch"));
                }
                let item = serde_json::from_slice(&payload).map_err(|error| {
                    Error::config_with_private(
                        "WAL record could not be decoded",
                        microcrab_protocol::diagnostic::json_reason(&error),
                    )
                })?;
                out.push(item);
                continue;
            }
        }
        if matches!(mode, Replay::RepairTail) {
            let file = reader.into_inner();
            file.set_len(offset)?;
            file.sync_all()?;
        }
        return Ok(out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sidecar_inspection_preserves_every_torn_tail_until_writer_recovery() {
        let path = std::env::temp_dir().join(format!("microcrab-wal-{}", uuid::Uuid::new_v4()));
        let magic = b"MCWAL\x01\0\0";
        let payload = b"42";
        let mut frame = magic.to_vec();
        frame.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        frame.extend_from_slice(&Sha256::digest(payload));
        frame.extend_from_slice(payload);
        for end in 1..frame.len() {
            let bytes = [&frame[..], &frame[..end]].concat();
            fs::write(&path, &bytes).unwrap();
            assert_eq!(
                read_frames::<u64>(&path, magic, Replay::Inspect).unwrap(),
                [42]
            );
            assert_eq!(fs::read(&path).unwrap(), bytes);
            assert_eq!(
                read_frames::<u64>(&path, magic, Replay::RepairTail).unwrap(),
                [42]
            );
            assert_eq!(fs::read(&path).unwrap(), frame);
        }
        frame[0] ^= 1;
        fs::write(&path, &frame).unwrap();
        assert!(read_frames::<u64>(&path, magic, Replay::RepairTail).is_err());
        assert_eq!(fs::read(&path).unwrap(), frame);
        fs::remove_file(path).unwrap();
    }
}
