//! Immutable records plus one atomically replaced committed head. Orphan partial
//! records are never read as committed and are never silently repaired on reopen.
use super::*;
use crate::record_frames;
mod deltas;
use super::graph::{DisplayGraphCheckpoint, GraphDelta};
use deltas::DeltaLog;
use std::{
    fs::{self, File, OpenOptions},
    io::BufReader,
    path::Path,
};

pub(super) struct Store {
    directory: PathBuf,
    head: Head,
    graph: DisplayGraph,
    deltas: DeltaLog,
    max_frame_bytes: usize,
    _lock: File,
    failed: bool,
}
fn path(directory: &Path, name: &str) -> Result<PathBuf, Error> {
    let path = directory.join(name);
    if path.try_exists()?
        && (fs::symlink_metadata(&path)?.file_type().is_symlink()
            || path.canonicalize()?.parent() != Some(directory))
    {
        return Err(failure("display path escapes archive directory"));
    }
    Ok(path)
}
fn head(directory: &Path, scope: &DisplayScope) -> Result<Option<Head>, Error> {
    scope.validate()?;
    if !directory.try_exists()? {
        return Ok(None);
    }
    let directory = directory.canonicalize()?;
    let path = path(&directory, "head.json")?;
    let bytes = match crate::fs_atomic::read_file(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let head: Head = serde_json::from_slice(&record_frames::read(bytes.as_slice(), usize::MAX)?)?;
    head.validate(scope)?;
    Ok(Some(head))
}
fn read_record(directory: &Path, sequence: u64) -> Result<Envelope, Error> {
    let path = path(directory, &format!("{sequence:020}.json"))?;
    let bytes = record_frames::read(BufReader::new(File::open(path)?), usize::MAX)?;
    Ok(serde_json::from_slice(&bytes)?)
}
fn sync_directory(directory: &Path) -> Result<(), Error> {
    // Windows does not permit opening directories as ordinary File handles.
    #[cfg(unix)]
    File::open(directory)?.sync_all()?;
    let _ = directory;
    Ok(())
}
fn publish_head(directory: &Path, head: &Head, cap: usize) -> Result<(), Error> {
    let temp = path(directory, &format!(".head-{}.tmp", uuid::Uuid::new_v4()))?;
    let bytes = serde_json::to_vec(head)?;
    write_record(&path(directory, "head.json")?, temp, &bytes, cap)
}

fn write_record(
    destination: &Path,
    temporary: PathBuf,
    bytes: &[u8],
    cap: usize,
) -> Result<(), Error> {
    let mut framed = Vec::new();
    let bytes = if bytes.len() <= cap {
        bytes
    } else {
        record_frames::write(&mut framed, bytes, cap)?;
        &framed
    };
    crate::fs_atomic::write_atomic(destination, temporary, bytes, false, true, || {})?;
    Ok(())
}
fn read_checkpoint(directory: &Path) -> Result<Option<DisplayGraphCheckpoint>, Error> {
    let cp_path = path(directory, "graph_checkpoint.json")?;
    let file = match File::open(cp_path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let bytes = record_frames::read(BufReader::new(file), usize::MAX)?;
    Ok(Some(serde_json::from_slice(&bytes)?))
}
impl Store {
    pub(super) fn open(
        directory: &Path,
        scope: &DisplayScope,
        max_frame_bytes: usize,
    ) -> Result<Self, Error> {
        scope.validate()?;
        fs::create_dir_all(directory)?;
        let directory = directory.canonicalize()?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path(&directory, ".display.lock")?)?;
        lock.try_lock()
            .map_err(|_| failure("display archive already has an exclusive writer"))?;
        let head = match head(&directory, scope)? {
            Some(head) => head,
            None => {
                let head = Head::empty(scope.clone());
                publish_head(&directory, &head, max_frame_bytes)?;
                head
            }
        };
        const RESUME_THRESHOLD: u64 = 64;
        // Reopen resumes from the latest verified incremental delta chain (>= 64 records, or legacy
        // checkpoint); smaller stores verify every record hash on disk from sequence 1.
        let (mut start_seq, mut previous, mut graph) = if let Some(cp) =
            read_checkpoint(&directory)?
            && cp.sequence > 0
            && cp.sequence <= head.sequence
            && cp.high_water == cp.sequence
            && cp.scope == *scope
        {
            let envelope = read_record(&directory, cp.sequence)?;
            check(&envelope, cp.sequence, envelope.previous.as_deref())?;
            if envelope.hash != cp.hash {
                return Err(failure("display checkpoint hash mismatch"));
            }
            let seq = cp.sequence;
            let hash = envelope.hash;
            (seq + 1, Some(hash), DisplayGraph::from_checkpoint(cp))
        } else {
            (1, None, DisplayGraph::empty(scope.clone()))
        };
        let (delta_log, deltas) = DeltaLog::read(&directory, start_seq - 1, head.sequence, scope)?;
        // A preserved tail can leave a gap between lanes. Resume only from the
        // contiguous derived prefix. Any later archive records still get checked.
        let prefix: Vec<_> = deltas
            .iter()
            .zip(start_seq..)
            .take_while(|(delta, sequence)| delta.meta.sequence == *sequence)
            .map(|(delta, _)| delta)
            .collect();
        if let Some(last) = prefix.last()
            && last.meta.sequence >= RESUME_THRESHOLD
        {
            let envelope = read_record(&directory, last.meta.sequence)?;
            check(&envelope, last.meta.sequence, envelope.previous.as_deref())?;
            if envelope.hash == last.meta.hash {
                let last_seq = last.meta.sequence;
                for delta in prefix {
                    graph.apply_delta(delta);
                }
                start_seq = last_seq + 1;
                previous = Some(envelope.hash);
            }
        }
        let mut delta_iter = deltas.into_iter().peekable();
        for sequence in start_seq..=head.sequence {
            let envelope = read_record(&directory, sequence)?;
            check(&envelope, sequence, previous.as_deref())?;
            while delta_iter
                .peek()
                .is_some_and(|delta| delta.meta.sequence < sequence)
            {
                delta_iter.next();
            }
            if delta_iter.peek().is_some_and(|delta| {
                delta.meta.sequence == sequence && delta.meta.hash == envelope.hash
            }) {
                let delta = delta_iter.next().unwrap();
                graph.apply_delta(&delta);
            } else {
                graph.apply(&envelope.record)?;
            }
            previous = Some(envelope.hash);
        }
        if previous != head.hash {
            return Err(failure("display committed head hash mismatch"));
        }
        Ok(Self {
            directory,
            head,
            graph,
            deltas: delta_log,
            max_frame_bytes,
            _lock: lock,
            failed: false,
        })
    }
}
impl DisplayStore for Store {
    fn append(&mut self, expected: u64, record: &ArchiveRecord) -> Result<(), Error> {
        if self.failed {
            return Err(failure("display writer failed; reopen required"));
        }
        validate_append(expected, &self.head, record)?;
        self.graph.validate(record)?;
        let result = (|| {
            let envelope = Envelope {
                previous: self.head.hash.clone(),
                hash: hash(self.head.hash.as_deref(), record)?,
                record: record.clone(),
            };
            let next = Head {
                sequence: record.sequence,
                hash: Some(envelope.hash.clone()),
                ..self.head.clone()
            };
            let delta = self.graph.plan_delta(record, envelope.hash.clone())?;
            let destination = path(&self.directory, &format!("{:020}.json", record.sequence))?;
            // Anything above the committed head is unacknowledged crash evidence.
            // Preserve it under a unique name; never overwrite committed records.
            if destination.try_exists()? {
                let orphan = path(
                    &self.directory,
                    &format!(".orphan-{}-{}.json", record.sequence, uuid::Uuid::new_v4()),
                )?;
                fs::rename(&destination, orphan)?;
            }
            let temporary = path(
                &self.directory,
                &format!(".record-{}.tmp", uuid::Uuid::new_v4()),
            )?;
            let bytes = serde_json::to_vec(&envelope)?;
            write_record(&destination, temporary, &bytes, self.max_frame_bytes)?;
            self.deltas
                .append(&self.directory, &delta, self.max_frame_bytes)?;
            publish_head(&self.directory, &next, self.max_frame_bytes)?;
            self.head = next;
            self.graph.apply_delta(&delta);
            Ok(())
        })();
        if result.is_err() {
            self.failed = true;
        }
        result
    }
    fn revision(&mut self) -> Result<u64, Error> {
        Ok(self.head.sequence)
    }
    fn flush(&mut self) -> Result<(), Error> {
        if self.failed {
            return Err(failure("display writer failed; reopen required"));
        }
        sync_directory(&self.directory)
    }
}
pub(super) fn revision(directory: &Path, scope: &DisplayScope) -> Result<Option<u64>, Error> {
    Ok(head(directory, scope)?.map(|head| head.sequence))
}
pub(super) fn query(
    directory: &Path,
    scope: &DisplayScope,
    after: u64,
    high: Option<u64>,
    limit: usize,
) -> Result<Option<DisplayPage>, Error> {
    let Some(head) = head(directory, scope)? else {
        return Ok(None);
    };
    let high_water = page_bounds(&head, after, high, limit)?;
    let directory = directory.canonicalize()?;
    let mut previous = if after == 0 {
        None
    } else {
        let boundary = read_record(&directory, after)?;
        check(&boundary, after, boundary.previous.as_deref())?;
        Some(boundary.hash)
    };
    let mut records = Vec::new();
    let end = high_water.min(after.saturating_add(u64::try_from(limit).unwrap_or(u64::MAX)));
    if after < end {
        for sequence in (after + 1)..=end {
            let envelope = read_record(&directory, sequence)?;
            check(&envelope, sequence, previous.as_deref())?;
            previous = Some(envelope.hash);
            records.push(envelope.record);
        }
    }
    if end == head.sequence && previous != head.hash {
        return Err(failure("display committed head hash mismatch"));
    }
    let last = records.last().map_or(after, |record| record.sequence);
    Ok(Some(DisplayPage {
        records,
        high_water,
        next_cursor: (last < high_water).then_some(last),
    }))
}
