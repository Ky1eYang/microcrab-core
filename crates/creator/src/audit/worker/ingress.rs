use super::Command;
use crate::audit::recorder::{error, json_error};
use microcrab_auditor::AuditorError;
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::VecDeque,
    fs::File,
    io::{self, BufRead, BufReader, BufWriter, Seek, Write},
};
use tokio::sync::OwnedSemaphorePermit;

#[derive(Default)]
pub(super) struct Ingress {
    resident: VecDeque<(u64, Command, OwnedSemaphorePermit)>,
    scratch: Option<File>,
    spilled: u64,
    pub(super) publication: u64,
}

impl Ingress {
    pub(super) fn enqueue(&mut self, command: Command, permit: OwnedSemaphorePermit) {
        self.resident.push_back((self.spilled, command, permit));
    }

    pub(super) fn spill(&mut self, publication: &Value) -> Result<(), AuditorError> {
        let next = self
            .spilled
            .checked_add(1)
            .ok_or_else(|| error("audit spill sequence overflow"))?;
        if self.scratch.is_none() {
            self.scratch = Some(tempfile::tempfile().map_err(|e| scratch_error("create", e))?);
        }
        let file = self.scratch.as_mut().expect("scratch was opened above");
        let mut writer = BufWriter::new(file);
        serde_json::to_writer(&mut writer, publication).map_err(json_error)?;
        writer
            .write_all(b"\n")
            .and_then(|_| writer.flush())
            .map_err(|e| scratch_error("write", e))?;
        self.spilled = next;
        Ok(())
    }

    #[cfg(all(test, feature = "storage-file"))]
    pub(super) fn spill_bytes(&mut self) -> Option<Vec<u8>> {
        use std::io::Read;

        let scratch = self.scratch.as_mut()?;
        let position = scratch.stream_position().unwrap();
        scratch.rewind().unwrap();
        let mut bytes = Vec::new();
        scratch.read_to_end(&mut bytes).unwrap();
        scratch.seek(io::SeekFrom::Start(position)).unwrap();
        Some(bytes)
    }

    // Each resident command carries the spill position at admission. This lets
    // one writer merge both lanes without a memory entry for each spilled record.
    pub(super) fn next(&mut self, reader: &mut ScratchReader) -> Result<Next, AuditorError> {
        let before = self.resident.front().map_or(self.spilled, |entry| entry.0);
        if reader.consumed < before {
            if reader.consumed == reader.end {
                let file = self
                    .scratch
                    .take()
                    .ok_or_else(|| error("audit spill segment missing"))?;
                reader.file = Some(BufReader::new(file));
                reader.end = self.spilled;
                reader.rewind = true;
            }
            return Ok(Next::Spilled);
        }
        Ok(self
            .resident
            .pop_front()
            .map_or(Next::Idle, |(_, command, _)| Next::Resident(Box::new(command))))
    }
}

pub(super) enum Next {
    Resident(Box<Command>),
    Spilled,
    Idle,
}

#[derive(Default)]
pub(super) struct ScratchReader {
    file: Option<BufReader<File>>,
    consumed: u64,
    end: u64,
    rewind: bool,
}

impl ScratchReader {
    pub(super) fn read(&mut self) -> Result<Value, AuditorError> {
        let reader = self
            .file
            .as_mut()
            .ok_or_else(|| error("audit spill reader missing"))?;
        if self.rewind {
            reader.rewind().map_err(|e| scratch_error("seek", e))?;
            self.rewind = false;
        }
        let mut bytes = Vec::new();
        reader
            .read_until(b'\n', &mut bytes)
            .map_err(|e| scratch_error("read", e))?;
        if !bytes.ends_with(b"\n") {
            return Err(error("incomplete audit spill publication"));
        }
        // The private bytes were serialized by this process from a valid Value.
        let mut decoder = serde_json::Deserializer::from_slice(&bytes);
        decoder.disable_recursion_limit();
        let value = Value::deserialize(&mut decoder).map_err(json_error)?;
        decoder.end().map_err(json_error)?;
        self.consumed += 1;
        if self.consumed == self.end {
            self.file = None;
        }
        Ok(value)
    }
}

fn scratch_error(operation: &str, source: io::Error) -> AuditorError {
    error(format!(
        "audit spill {operation} failed: {}; kind={:?}; os_error={:?}",
        microcrab_protocol::diagnostic::describe(&source, 1800),
        source.kind(),
        source.raw_os_error()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::sync::{Semaphore, oneshot};

    #[test]
    fn spill_watermarks_order_barriers_and_reclaim_drained_segments() {
        let mut ingress = Ingress::default();
        let mut reader = ScratchReader::default();
        let capacity = Arc::new(Semaphore::new(1));
        let before = serde_json::json!({"value": f64::from_bits(0x3ff0_0000_0000_0001)});
        let after = serde_json::json!({"value": "later"});
        ingress.enqueue(
            Command::Published(Value::Null),
            capacity.clone().try_acquire_owned().unwrap(),
        );
        ingress.spill(&before).unwrap();
        assert!(matches!(
            ingress.next(&mut reader).unwrap(),
            Next::Resident(cmd) if matches!(*cmd, Command::Published(Value::Null))
        ));
        let (reply, _result) = oneshot::channel();
        ingress.enqueue(Command::Flush(reply), capacity.try_acquire_owned().unwrap());
        ingress.spill(&after).unwrap();
        assert!(matches!(ingress.next(&mut reader).unwrap(), Next::Spilled));
        assert_eq!(reader.read().unwrap(), before);
        assert!(matches!(
            ingress.next(&mut reader).unwrap(),
            Next::Resident(cmd) if matches!(*cmd, Command::Flush(_))
        ));
        assert!(matches!(ingress.next(&mut reader).unwrap(), Next::Spilled));
        assert_eq!(reader.read().unwrap(), after);
        assert!(matches!(ingress.next(&mut reader).unwrap(), Next::Idle));
        assert!(ingress.scratch.is_none());
        assert!(reader.file.is_none());
    }

    #[test]
    fn truncated_private_spill_reports_failure_without_consuming_the_record() {
        let mut ingress = Ingress::default();
        let mut reader = ScratchReader::default();
        ingress
            .spill(&serde_json::json!({"fixture": true}))
            .unwrap();
        ingress.scratch.as_ref().unwrap().set_len(1).unwrap();
        assert!(matches!(ingress.next(&mut reader).unwrap(), Next::Spilled));
        assert_eq!(
            reader.read().unwrap_err().0,
            "incomplete audit spill publication"
        );
        assert_eq!(reader.consumed, 0);
    }
}
