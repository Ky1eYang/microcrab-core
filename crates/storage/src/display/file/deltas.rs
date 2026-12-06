//! Mixed JSONL and framed graph deltas. A seal preserves an unusable suffix
//! and gives subsequent appends a clean lane without altering old bytes.
use super::{GraphDelta, failure, path, sync_directory};
use crate::record_frames::{self, MAGIC};
use microcrab_session::Error;
use std::{
    fs::{File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
};

pub(super) struct DeltaLog {
    lane: u64,
    sealed_at: Option<u64>,
    file: Option<File>,
}

fn lane_path(directory: &Path, lane: u64) -> Result<PathBuf, Error> {
    if lane == 0 {
        return path(directory, "graph_delta.jsonl");
    }
    path(directory, &format!("graph_delta.{lane}.jsonl"))
}

fn seal_path(directory: &Path, lane: u64) -> Result<PathBuf, Error> {
    path(directory, &format!(".graph_delta.{lane}.seal"))
}

fn next_lane(lane: u64) -> Result<u64, Error> {
    lane.checked_add(1)
        .ok_or_else(|| failure("display graph lane overflow"))
}

fn read_seal(directory: &Path, lane: u64) -> Result<Option<u64>, Error> {
    let mut file = match File::open(seal_path(directory, lane)?) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut bytes = [0; 8];
    file.read_exact(&mut bytes)?;
    if file.read(&mut [0])? != 0 {
        return Err(failure("invalid display graph lane seal"));
    }
    Ok(Some(u64::from_be_bytes(bytes)))
}

impl DeltaLog {
    pub(super) fn read(
        directory: &Path,
        after: u64,
        high: u64,
        scope: &super::DisplayScope,
    ) -> Result<(Self, Vec<GraphDelta>), Error> {
        let mut lane = 0;
        let mut previous = after;
        let mut deltas = Vec::new();
        loop {
            let seal = read_seal(directory, lane)?;
            let file = match File::open(lane_path(directory, lane)?) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::NotFound && seal.is_none() => {
                    return Ok((
                        Self {
                            lane,
                            sealed_at: None,
                            file: None,
                        },
                        deltas,
                    ));
                }
                Err(error) => return Err(error.into()),
            };
            let file_len = file.metadata()?.len();
            let length = seal.unwrap_or(file_len);
            if length > file_len {
                return Err(failure("display graph lane seal exceeds file length"));
            }
            let mut reader = BufReader::new(file.take(length));
            let mut first = true;
            let sealed_at = loop {
                let offset = length - reader.get_ref().limit() - reader.buffer().len() as u64;
                if offset == length {
                    break None;
                }
                if previous == high && previous != after {
                    break Some(offset);
                }
                let delta = match read_unit(&mut reader) {
                    Ok(Some(delta)) => delta,
                    Ok(None) => continue,
                    Err(Error::Io(error)) if error.kind() != io::ErrorKind::UnexpectedEof => {
                        return Err(error.into());
                    }
                    Err(_) => break Some(offset),
                };
                let sequence = delta.meta.sequence;
                if delta.meta.scope != *scope
                    || delta.meta.high_water != sequence
                    || sequence > high
                {
                    break Some(offset);
                }
                if sequence <= previous {
                    continue;
                }
                if sequence != previous + 1 && (lane == 0 || !first) {
                    break Some(offset);
                }
                first = false;
                previous = sequence;
                deltas.push(delta);
            };
            if seal.is_none() {
                return Ok((
                    Self {
                        lane,
                        sealed_at,
                        file: None,
                    },
                    deltas,
                ));
            }
            lane = next_lane(lane)?;
        }
    }

    pub(super) fn append(
        &mut self,
        directory: &Path,
        delta: &GraphDelta,
        cap: usize,
    ) -> Result<(), Error> {
        if let Some(offset) = self.sealed_at {
            let temporary = path(
                directory,
                &format!(".graph-seal-{}.tmp", uuid::Uuid::new_v4()),
            )?;
            crate::fs_atomic::write_atomic(
                &seal_path(directory, self.lane)?,
                temporary,
                &offset.to_be_bytes(),
                false,
                true,
                || {},
            )?;
            self.lane = next_lane(self.lane)?;
            self.sealed_at = None;
        }
        if self.file.is_none() {
            self.file = Some(
                OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(lane_path(directory, self.lane)?)?,
            );
        }
        let file = self.file.as_mut().expect("display delta lane opened");
        let bytes = serde_json::to_vec(delta)?;
        if bytes.len() < cap {
            file.write_all(&bytes)?;
            file.write_all(b"\n")?;
        } else {
            for (header, bytes) in record_frames::frames(&bytes, cap) {
                file.write_all(&header)?;
                file.write_all(bytes)?;
            }
        }
        file.sync_all()?;
        sync_directory(directory)
    }
}

fn read_unit(reader: &mut impl BufRead) -> Result<Option<GraphDelta>, Error> {
    if reader.fill_buf()?.first() == MAGIC.first() {
        let mut prefix = [0; MAGIC.len()];
        reader.read_exact(&mut prefix)?;
        if &prefix != MAGIC {
            return Err(failure("invalid display graph frame prefix"));
        }
        let bytes = record_frames::read_through_terminal(reader, usize::MAX)?;
        return Ok(Some(serde_json::from_slice(&bytes)?));
    }
    let mut bytes = Vec::new();
    reader.read_until(b'\n', &mut bytes)?;
    if bytes.last() != Some(&b'\n') {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
    }
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    Ok(Some(serde_json::from_slice(&bytes)?))
}
