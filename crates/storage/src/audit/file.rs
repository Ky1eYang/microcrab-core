//! Explicit file alternative. Legacy canonical lines and framed records share
//! the append lane. One OS lock owns that lane across reopen.
use super::{AuditStore, DEFAULT_MAX_FRAME_BYTES, is_canonical_line, validate_frame_bytes};
use crate::record_frames::{self, MAGIC};
use microcrab_session::Error;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Cursor, Read, Take, Write},
    path::{Path, PathBuf},
};

pub struct FileAuditStore {
    directory: PathBuf,
    file: File,
    max_frame_bytes: usize,
    _lock: File,
}

struct SnapshotReader {
    file: BufReader<Take<File>>,
    framed: Cursor<Vec<u8>>,
    in_legacy_line: bool,
}

impl SnapshotReader {
    fn new(file: File) -> io::Result<Self> {
        let length = file.metadata()?.len();
        Ok(Self {
            file: BufReader::new(file.take(length)),
            framed: Cursor::new(Vec::new()),
            in_legacy_line: false,
        })
    }
}

impl Read for SnapshotReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let copied = self.framed.read(output)?;
        if copied != 0 || output.is_empty() {
            return Ok(copied);
        }
        self.framed = Cursor::new(Vec::new());
        let available = self.file.fill_buf()?;
        let Some(first) = available.first() else {
            return Ok(0);
        };
        if !self.in_legacy_line && *first == MAGIC[0] {
            // A partial matching prefix is an incomplete tail. A mismatch
            // among bytes already present is durable corruption.
            for expected in MAGIC {
                let mut byte = [0];
                self.file.read_exact(&mut byte)?;
                if byte[0] != *expected {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid audit frame magic",
                    ));
                }
            }
            let record = record_frames::read_through_terminal(&mut self.file, usize::MAX).map_err(
                |error| match error {
                    Error::Io(error) => error,
                    error => io::Error::new(io::ErrorKind::InvalidData, error.diagnostic_reason()),
                },
            )?;
            if !is_canonical_line(&record) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid framed audit line",
                ));
            }
            self.framed = Cursor::new(record);
            return self.framed.read(output);
        }
        if !self.in_legacy_line && !matches!(*first, b'{' | b' ' | b'\t' | b'\r' | b'\n') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid audit record prefix",
            ));
        }
        // Stream legacy bytes through the end of this line so a following frame
        // is detected even if it shares this buffer or the caller's buffer.
        let available = &available[..available.len().min(output.len())];
        let newline = available.iter().position(|byte| *byte == b'\n');
        let count = newline.map_or(available.len(), |index| index + 1);
        output[..count].copy_from_slice(&available[..count]);
        self.file.consume(count);
        self.in_legacy_line = newline.is_none();
        Ok(count)
    }
}
fn failure(message: &'static str) -> Error {
    Error::audit(message)
}
fn checked_path(directory: &Path, name: &str) -> Result<PathBuf, Error> {
    let path = directory.join(name);
    if path.try_exists()?
        && (fs::symlink_metadata(&path)?.file_type().is_symlink()
            || path.canonicalize()?.parent() != Some(directory))
    {
        return Err(failure("audit path escapes session directory"));
    }
    Ok(path)
}
impl FileAuditStore {
    pub fn open(directory: &Path) -> Result<Self, Error> {
        Self::open_with_frame_bytes(directory, DEFAULT_MAX_FRAME_BYTES)
    }
    pub fn open_with_frame_bytes(directory: &Path, max_frame_bytes: usize) -> Result<Self, Error> {
        validate_frame_bytes(max_frame_bytes)?;
        fs::create_dir_all(directory)?;
        let directory = directory.canonicalize()?;
        for name in [
            "request",
            "events.jsonl",
            "plugin-audit.jsonl",
            "plugin-audit",
        ] {
            if directory.join(name).try_exists()? {
                return Err(failure("legacy audit format; evidence is unchanged"));
            }
        }
        let path = checked_path(&directory, "audit.jsonl")?;
        let lock_path = checked_path(&directory, ".audit.lock")?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock_path)?;
        lock.try_lock()
            .map_err(|_| failure("audit already has an exclusive writer"))?;
        if path.try_exists()? && fs::metadata(&path)?.len() == 0 {
            return Err(failure("empty audit file; evidence is unchanged"));
        }
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(path)?;
        Ok(Self {
            directory,
            file,
            max_frame_bytes,
            _lock: lock,
        })
    }
    pub fn inspect(directory: &Path) -> Result<Option<Box<dyn Read + Send>>, Error> {
        let path = directory.join("audit.jsonl");
        let file = match File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        checked_path(&directory.canonicalize()?, "audit.jsonl")?;
        Ok(Some(Box::new(SnapshotReader::new(file)?)))
    }
}
impl AuditStore for FileAuditStore {
    fn reader(&mut self) -> Result<Box<dyn Read + Send>, Error> {
        let path = checked_path(&self.directory, "audit.jsonl")?;
        Ok(Box::new(SnapshotReader::new(File::open(path)?)?))
    }
    fn append(
        &mut self,
        _: u64,
        _: Option<&str>,
        _: u64,
        _: &str,
        record: &[u8],
    ) -> Result<(), Error> {
        if !is_canonical_line(record) {
            return Err(failure("invalid canonical audit line"));
        }
        record_frames::write(&mut self.file, record, self.max_frame_bytes)?;
        self.file.flush()?;
        self.file.sync_all()?;
        Ok(())
    }
    fn flush(&mut self) -> Result<(), Error> {
        self.file.sync_all()?;
        Ok(())
    }
}
