use super::Command;
use crate::audit::recorder::{error, json_error};
use microcrab_auditor::AuditorError;
use serde::Deserialize;
use serde_json::Value;
use std::collections::VecDeque;
use tokio::sync::OwnedSemaphorePermit;

/// Default bounded memory cap for spilled non-blocking audit publications (64 MiB).
pub(super) const DEFAULT_MAX_SPILL_BYTES: usize = 64 * 1024 * 1024;

pub(super) struct Ingress {
    resident: VecDeque<(u64, Command, OwnedSemaphorePermit)>,
    scratch: VecDeque<Vec<u8>>,
    scratch_bytes: usize,
    max_spill_bytes: usize,
    spilled: u64,
    pub(super) publication: u64,
}

impl Default for Ingress {
    fn default() -> Self {
        Self {
            resident: VecDeque::new(),
            scratch: VecDeque::new(),
            scratch_bytes: 0,
            max_spill_bytes: DEFAULT_MAX_SPILL_BYTES,
            spilled: 0,
            publication: 0,
        }
    }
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
        let bytes = serde_json::to_vec(publication).map_err(json_error)?;
        let next_bytes = self
            .scratch_bytes
            .checked_add(bytes.len())
            .filter(|&total| total <= self.max_spill_bytes)
            .ok_or_else(|| error("audit spill memory budget exceeded"))?;
        self.scratch.push_back(bytes);
        self.scratch_bytes = next_bytes;
        self.spilled = next;
        Ok(())
    }

    // Each resident command carries the spill position at admission. This lets
    // one writer merge both lanes without a memory entry for each spilled record.
    pub(super) fn next(&mut self, reader: &mut ScratchReader) -> Result<Next, AuditorError> {
        let before = self.resident.front().map_or(self.spilled, |entry| entry.0);
        if reader.consumed < before {
            if reader.consumed == reader.end {
                if self.scratch.is_empty() {
                    return Err(error("audit spill segment missing"));
                }
                reader.batch.append(&mut self.scratch);
                self.scratch_bytes = 0;
                reader.end = self.spilled;
            }
            return Ok(Next::Spilled);
        }
        Ok(self
            .resident
            .pop_front()
            .map_or(Next::Idle, |(_, command, _)| {
                Next::Resident(Box::new(command))
            }))
    }
}

pub(super) enum Next {
    Resident(Box<Command>),
    Spilled,
    Idle,
}

#[derive(Default)]
pub(super) struct ScratchReader {
    batch: VecDeque<Vec<u8>>,
    consumed: u64,
    end: u64,
}

impl ScratchReader {
    pub(super) fn read(&mut self) -> Result<Value, AuditorError> {
        let bytes = self
            .batch
            .pop_front()
            .ok_or_else(|| error("audit spill reader missing"))?;
        // The private bytes were serialized by this process from a valid Value.
        let mut decoder = serde_json::Deserializer::from_slice(&bytes);
        decoder.disable_recursion_limit();
        let value = Value::deserialize(&mut decoder).map_err(json_error)?;
        decoder.end().map_err(json_error)?;
        self.consumed += 1;
        Ok(value)
    }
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
        assert!(ingress.scratch.is_empty());
        assert_eq!(ingress.scratch_bytes, 0);
        assert!(reader.batch.is_empty());
    }

    #[test]
    fn spill_budget_overflow_fails_closed_without_mutating_state() {
        let mut ingress = Ingress {
            max_spill_bytes: 16,
            ..Ingress::default()
        };
        let err = ingress
            .spill(&serde_json::json!({"value": "exceeds-sixteen-bytes"}))
            .unwrap_err();
        assert!(
            err.0.contains("audit spill memory budget exceeded"),
            "unexpected error: {}",
            err.0
        );
        assert_eq!(ingress.spilled, 0);
        assert!(ingress.scratch.is_empty());
        assert_eq!(ingress.scratch_bytes, 0);
    }
}
