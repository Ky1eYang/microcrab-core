use super::{DEFAULT_FRAME_BYTES, validate_frame_bytes, validate_line};
use crate::record_frames::{self, MAGIC};
use microcrab_session::Error;
use std::{
    fs::{File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Take},
    path::{Path, PathBuf},
};

pub struct FileUsageStore {
    file: File,
    summary_path: PathBuf,
    max_frame_bytes: usize,
    verified_end: Option<u64>,
    _lock: File,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct UsageCheckpoint {
    pub offset: u64,
    pub payload: Vec<u8>,
}

struct PinnedLedger {
    input: BufReader<Take<File>>,
    end: u64,
    verified_end: u64,
}

impl PinnedLedger {
    fn new(mut file: File, end: u64) -> Result<Self, Error> {
        file.seek(SeekFrom::Start(0))?;
        Ok(Self {
            input: BufReader::new(file.take(end)),
            end,
            verified_end: 0,
        })
    }

    fn position(&self) -> u64 {
        self.end - self.input.get_ref().limit() - self.input.buffer().len() as u64
    }

    fn next_record(&mut self) -> Result<Option<Vec<u8>>, Error> {
        let Some(&first) = self.input.fill_buf()?.first() else {
            if self.position() != self.end {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
            }
            return Ok(None);
        };
        let record = if first == MAGIC[0] {
            let read = (|| {
                for expected in MAGIC {
                    let mut byte = [0];
                    self.input.read_exact(&mut byte)?;
                    if byte[0] != *expected {
                        return Err(Error::audit("invalid usage frame magic"));
                    }
                }
                record_frames::read_through_terminal(&mut self.input, usize::MAX)
            })();
            match read {
                Err(Error::Io(error))
                    if error.kind() == io::ErrorKind::UnexpectedEof
                        && self.position() == self.end =>
                {
                    return Ok(None);
                }
                result => result?,
            }
        } else {
            let mut line = Vec::new();
            self.input.read_until(b'\n', &mut line)?;
            if !line.ends_with(b"\n") {
                if self.position() != self.end {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
                }
                match serde_json::from_slice::<serde::de::IgnoredAny>(&line) {
                    Ok(_) => return Ok(None),
                    Err(error) if error.is_eof() => return Ok(None),
                    Err(error) => return Err(error.into()),
                }
            }
            line
        };
        validate_line(&record)?;
        serde_json::from_slice::<serde::de::IgnoredAny>(&record)?;
        self.verified_end = self.position();
        Ok(Some(record))
    }

    fn seek_verified(&mut self, offset: u64) -> Result<bool, Error> {
        if offset > self.end {
            return Ok(false);
        }
        while self.verified_end < offset && self.next_record()?.is_some() {}
        Ok(self.verified_end == offset)
    }

    fn replay<T: Default>(
        mut self,
        summary: Option<UsageCheckpoint>,
        decode: impl FnOnce(&[u8]) -> Option<T>,
        mut apply: impl FnMut(&mut T, &[u8]) -> Result<(), Error>,
    ) -> Result<(T, u64, u64), Error> {
        let mut total = T::default();
        if let Some(summary) = summary
            && summary.offset != 0
            && let Some(checkpoint) = decode(&summary.payload)
        {
            if self.seek_verified(summary.offset)? {
                total = checkpoint;
            } else {
                // Rewind the same opened file to rebuild totals under the original bound.
                self = Self::new(self.input.into_inner().into_inner(), self.end)?;
            }
        }
        while let Some(record) = self.next_record()? {
            apply(&mut total, &record)?;
        }
        Ok((total, self.verified_end, self.end))
    }
}

impl FileUsageStore {
    pub fn open(directory: &Path, filename: &str) -> Result<Self, Error> {
        Self::open_with_frame_bytes(directory, filename, DEFAULT_FRAME_BYTES)
    }

    pub fn open_with_frame_bytes(
        directory: &Path,
        filename: &str,
        max_frame_bytes: usize,
    ) -> Result<Self, Error> {
        validate_frame_bytes(max_frame_bytes)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(directory.join(format!(".{filename}.lock")))?;
        lock.try_lock().map_err(io::Error::other)?;
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(directory.join(filename))?;
        Ok(Self {
            file,
            summary_path: summary_path(directory, filename),
            max_frame_bytes,
            verified_end: None,
            _lock: lock,
        })
    }

    pub fn recover<T: Default>(
        &mut self,
        decode: impl FnOnce(&[u8]) -> Option<T>,
        apply: impl FnMut(&mut T, &[u8]) -> Result<(), Error>,
    ) -> Result<T, Error> {
        let summary = read_summary(&self.summary_path)?;
        let (total, verified, end) = self.pinned()?.replay(summary, decode, apply)?;
        self.set_verified_end(verified, end)?;
        Ok(total)
    }

    /// Capture the checkpoint before pinning the append file, then use that same
    /// file and physical bound for verification, replay and any fallback.
    pub fn inspect<T: Default>(
        directory: &Path,
        filename: &str,
        decode: impl FnOnce(&[u8]) -> Option<T>,
        apply: impl FnMut(&mut T, &[u8]) -> Result<(), Error>,
    ) -> Result<T, Error> {
        let summary = Self::read_summary(directory, filename)?;
        let Some(reader) = open_pinned(directory, filename)? else {
            return Ok(T::default());
        };
        Ok(reader.replay(summary, decode, apply)?.0)
    }

    pub fn read_lines(directory: &Path, filename: &str) -> Result<Vec<String>, Error> {
        Self::read_lines_from(directory, filename, 0).map(|(lines, _)| lines)
    }

    pub fn read_lines_from(
        directory: &Path,
        filename: &str,
        offset: u64,
    ) -> Result<(Vec<String>, u64), Error> {
        let Some(mut reader) = open_pinned(directory, filename)? else {
            return Ok((Vec::new(), 0));
        };
        if !reader.seek_verified(offset)? {
            return Err(Error::audit(
                "usage offset does not name a verified record boundary",
            ));
        }
        let mut lines = Vec::new();
        while let Some(mut record) = reader.next_record()? {
            record.pop();
            if record.last() == Some(&b'\r') {
                record.pop();
            }
            lines.push(
                String::from_utf8(record)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?,
            );
        }
        Ok((lines, reader.verified_end))
    }

    pub fn read_summary(
        directory: &Path,
        filename: &str,
    ) -> Result<Option<UsageCheckpoint>, Error> {
        read_summary(&summary_path(directory, filename))
    }

    pub fn write_summary(&self, checkpoint: &UsageCheckpoint) -> Result<(), Error> {
        if self.verified_end != Some(checkpoint.offset)
            || checkpoint.offset != self.file.metadata()?.len()
        {
            return Err(Error::audit(
                "usage checkpoint does not match the verified ledger end",
            ));
        }
        let bytes = serde_json::to_vec(checkpoint)?;
        let framed;
        let bytes = if bytes.len() > self.max_frame_bytes {
            framed = {
                let mut encoded = Vec::new();
                record_frames::write(&mut encoded, &bytes, self.max_frame_bytes)?;
                encoded
            };
            &framed
        } else {
            &bytes
        };
        let temp = self
            .summary_path
            .with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
        crate::fs_atomic::write_atomic(&self.summary_path, temp, bytes, true, true, || {})?;
        Ok(())
    }

    pub fn append(&mut self, record: &[u8]) -> Result<u64, Error> {
        validate_line(record)?;
        serde_json::from_slice::<serde::de::IgnoredAny>(record)?;
        if self.verified_end.is_none() {
            let mut reader = self.pinned()?;
            while reader.next_record()?.is_some() {}
            self.set_verified_end(reader.verified_end, reader.end)?;
        }
        if self.verified_end != Some(self.file.metadata()?.len()) {
            return Err(Error::audit("usage ledger changed after verification"));
        }
        record_frames::write(&mut self.file, record, self.max_frame_bytes)?;
        self.file.sync_all()?;
        let end = self.file.metadata()?.len();
        self.verified_end = Some(end);
        Ok(end)
    }

    fn pinned(&self) -> Result<PinnedLedger, Error> {
        PinnedLedger::new(self.file.try_clone()?, self.file.metadata()?.len())
    }

    fn set_verified_end(&mut self, verified: u64, end: u64) -> Result<(), Error> {
        if verified != end {
            return Err(Error::audit("usage ledger has an incomplete tail"));
        }
        self.verified_end = Some(verified);
        Ok(())
    }
}

fn open_pinned(directory: &Path, filename: &str) -> Result<Option<PinnedLedger>, Error> {
    let file = match File::open(directory.join(filename)) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let end = file.metadata()?.len();
    Ok(Some(PinnedLedger::new(file, end)?))
}

fn summary_path(directory: &Path, filename: &str) -> PathBuf {
    directory.join(format!("{filename}.summary.json"))
}

fn read_summary(path: &Path) -> Result<Option<UsageCheckpoint>, Error> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let bytes = match record_frames::read(file, usize::MAX) {
        Ok(bytes) => bytes,
        Err(Error::Protocol(_)) => return Ok(None),
        Err(Error::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    };
    Ok(serde_json::from_slice(&bytes).ok())
}

#[cfg(test)]
mod tests;
