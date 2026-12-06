//! Replay mixed legacy and framed Directory WAL entries. Each Settle entry is one replay unit.
use crate::record_frames::{self, MAGIC};
use microcrab_session::Error;
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::{self, BufReader, Read, Seek, Write},
    path::Path,
};

pub(super) fn append<T: Serialize>(path: &Path, item: &T, cap: usize) -> Result<(), Error> {
    ordinary(path)?;
    let body = serde_json::to_vec(item)?;
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    for (header, bytes) in record_frames::frames(&body, cap) {
        file.write_all(&header)?;
        file.write_all(bytes)?;
    }
    file.sync_all()?;
    Ok(())
}

/// The exclusive Directory writer lock spans replay and tail repair. Checksum,
/// structural and JSON errors are hard failures, even on the final entry.
pub(super) fn replay<T: DeserializeOwned>(
    path: &Path,
    mut apply: impl FnMut(T) -> Result<(), Error>,
) -> Result<(), Error> {
    if !ordinary(path)? {
        return Ok(());
    }
    let file = OpenOptions::new().read(true).write(true).open(path)?;
    let file_len = file.metadata()?.len();
    let mut reader = BufReader::new(file);
    loop {
        let start = reader.stream_position()?;
        if start == file_len {
            return Ok(());
        }
        let entry = read_entry(&mut reader, file_len);
        match entry {
            Ok(entry) => apply(entry)?,
            Err(Error::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof => {
                // No descriptor can select any part of an unfinished transaction.
                let file = reader.into_inner();
                file.set_len(start)?;
                file.sync_all()?;
                return Ok(());
            }
            Err(error) => return Err(error),
        }
    }
}

fn read_entry<T: DeserializeOwned>(
    reader: &mut BufReader<fs::File>,
    file_len: u64,
) -> Result<T, Error> {
    let mut prefix = [0; 8];
    reader.read_exact(&mut prefix)?;
    let body = if &prefix == MAGIC {
        record_frames::read_through_terminal(reader, usize::MAX)?
    } else {
        let size = u64::from_le_bytes(prefix);
        let mut digest = [0; 32];
        reader.read_exact(&mut digest)?;
        if size > file_len.saturating_sub(reader.stream_position()?) {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        let mut body = Vec::new();
        reader.take(size).read_to_end(&mut body)?;
        if body.len() as u64 != size {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        if &Sha256::digest(&body)[..] != digest.as_slice() {
            return Err(Error::protocol("Directory WAL record checksum mismatch"));
        }
        body
    };
    Ok(serde_json::from_slice(&body)?)
}

fn ordinary(path: &Path) -> Result<bool, Error> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => Ok(true),
        Ok(_) => Err(Error::config("directory WAL is not an ordinary file")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}
