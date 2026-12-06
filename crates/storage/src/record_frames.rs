//! Physical framing of canonical storage record bytes. Plain legacy records remain readable.
use microcrab_session::Error;
#[cfg(feature = "storage-sqlite")]
use rusqlite::Rows;
use sha2::{Digest, Sha256};
#[cfg(feature = "storage-file")]
use std::io::Write;
use std::io::{self, Read};

pub(crate) const MAGIC: &[u8; 8] = b"MCJRNL\x01\0";
#[cfg(feature = "storage-sqlite")]
pub(crate) const SQLITE_FRAME_BYTES: usize = 1024 * 1024;

const HEADER_BYTES: usize = MAGIC.len() + 8 + 8 + 1 + 32;

#[cfg(feature = "storage-file")]
pub(crate) fn write(mut output: impl Write, bytes: &[u8], cap: usize) -> io::Result<()> {
    if bytes.len() <= cap {
        return output.write_all(bytes);
    }
    for (header, payload) in frames(bytes, cap) {
        output.write_all(&header)?;
        output.write_all(payload)?;
    }
    Ok(())
}

/// The validated configuration always fits the fixed envelope and data.
pub(crate) fn frames(
    bytes: &[u8],
    cap: usize,
) -> impl Iterator<Item = ([u8; HEADER_BYTES], &[u8])> {
    let capacity = cap - HEADER_BYTES;
    let digest = Sha256::digest(bytes);
    bytes
        .chunks(capacity)
        .enumerate()
        .map(move |(index, payload)| {
            let offset = index * capacity;
            let mut header = [0; HEADER_BYTES];
            header[..8].copy_from_slice(MAGIC);
            header[8..16].copy_from_slice(&(offset as u64).to_be_bytes());
            header[16..24].copy_from_slice(&(payload.len() as u64).to_be_bytes());
            header[24] = u8::from(offset + payload.len() == bytes.len());
            header[25..].copy_from_slice(&digest);
            (header, payload)
        })
}

#[cfg(feature = "storage-sqlite")]
pub(crate) fn is_frame(bytes: &[u8]) -> bool {
    if !bytes.starts_with(MAGIC) || bytes.len() <= HEADER_BYTES {
        return false;
    }
    let length = bytes[16..24].try_into().expect("fixed frame header");
    u64::from_be_bytes(length) == (bytes.len() - HEADER_BYTES) as u64
}

/// The optional read budget is an inspection allowance on decoded logical bytes.
/// Recovery passes `usize::MAX`. Reads never allocate from a stored length alone.
pub(crate) fn read(mut input: impl Read, budget: usize) -> Result<Vec<u8>, Error> {
    let mut prefix = Vec::with_capacity(MAGIC.len());
    (&mut input)
        .take(MAGIC.len() as u64)
        .read_to_end(&mut prefix)?;
    if prefix.as_slice() != MAGIC {
        if prefix.len() > budget {
            return Err(budget_exceeded());
        }
        let remaining = budget.saturating_sub(prefix.len());
        input
            .take((remaining as u64).saturating_add(1))
            .read_to_end(&mut prefix)?;
        if prefix.len() > budget {
            return Err(budget_exceeded());
        }
        return Ok(prefix);
    }

    let bytes = read_through_terminal(&mut input, budget)?;
    if input.read(&mut [0])? != 0 {
        return Err(bad_frame());
    }
    Ok(bytes)
}

/// The caller has consumed the initial magic. Returns exactly one logical
/// record, leaving the next byte unread for append-only storage replay.
pub(crate) fn read_through_terminal(mut input: impl Read, budget: usize) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    let mut hasher = Sha256::new();
    let mut digest = None;
    let mut scratch = [0; 8192];
    loop {
        let mut header = [0; HEADER_BYTES - MAGIC.len()];
        input.read_exact(&mut header)?;
        let (offset, rest) = header.split_first_chunk::<8>().expect("fixed frame header");
        let (length, rest) = rest.split_first_chunk::<8>().expect("fixed frame header");
        let (last, hash) = rest.split_first().expect("fixed frame header");
        let length = usize::try_from(u64::from_be_bytes(*length)).map_err(|_| bad_frame())?;
        if u64::from_be_bytes(*offset) != bytes.len() as u64
            || length == 0
            || !matches!(*last, 0 | 1)
        {
            return Err(bad_frame());
        }
        if length > budget.saturating_sub(bytes.len()) {
            return Err(budget_exceeded());
        }
        let expected =
            digest.get_or_insert_with(|| <[u8; 32]>::try_from(hash).expect("fixed frame header"));
        if expected.as_slice() != hash {
            return Err(bad_frame());
        }
        let mut remaining = length;
        while remaining != 0 {
            let count = remaining.min(scratch.len());
            input.read_exact(&mut scratch[..count])?;
            bytes.extend_from_slice(&scratch[..count]);
            hasher.update(&scratch[..count]);
            remaining -= count;
        }
        if *last == 1 {
            if &hasher.finalize()[..] != hash {
                return Err(bad_frame());
            }
            return Ok(bytes);
        }
        for expected in MAGIC {
            let mut byte = [0];
            input.read_exact(&mut byte)?;
            if byte[0] != *expected {
                return Err(bad_frame());
            }
        }
    }
}

fn budget_exceeded() -> Error {
    Error::Limit("journal inspection byte budget exceeded".into())
}

fn bad_frame() -> Error {
    Error::protocol("storage record fragments are inconsistent")
}

#[cfg(feature = "storage-sqlite")]
pub(crate) struct FragmentRows<'statement> {
    rows: Rows<'statement>,
    frame: io::Cursor<Vec<u8>>,
    ordinal: i64,
}

#[cfg(feature = "storage-sqlite")]
impl<'statement> FragmentRows<'statement> {
    pub(crate) fn new(rows: Rows<'statement>) -> Self {
        Self {
            rows,
            frame: io::Cursor::new(Vec::new()),
            ordinal: 0,
        }
    }
}

#[cfg(feature = "storage-sqlite")]
impl Read for FragmentRows<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let count = self.frame.read(output)?;
        if count != 0 || output.is_empty() {
            return Ok(count);
        }
        let Some(row) = self.rows.next().map_err(io::Error::other)? else {
            return Ok(0);
        };
        let ordinal: i64 = row.get(0).map_err(io::Error::other)?;
        let frame: Option<Vec<u8>> = row.get(1).map_err(io::Error::other)?;
        let Some(frame) = frame.filter(|bytes| ordinal == self.ordinal && is_frame(bytes)) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid SQLite storage fragment row",
            ));
        };
        self.ordinal += 1;
        self.frame = io::Cursor::new(frame);
        self.frame.read(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_continuation_differentiates_incomplete_from_corrupt() {
        let cap = 1024;
        let logical = vec![b'x'; cap + 1];
        let (header, bytes) = frames(&logical, cap).next().unwrap();
        let mut encoded = header.to_vec();
        encoded.extend_from_slice(bytes);
        encoded.extend_from_slice(&MAGIC[..2]);
        assert!(matches!(
            read(encoded.as_slice(), usize::MAX),
            Err(Error::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof
        ));
        let last = encoded.last_mut().unwrap();
        *last ^= 1;
        assert!(matches!(read(encoded.as_slice(), usize::MAX), Err(Error::Protocol(_))));
    }

    #[test]
    fn frame_headers_count_toward_the_cap_and_recovery_checks_all_bytes() {
        let cap = 1024;
        let logical = "{\"text\":\"🦀escaped\\\\\"}\n".repeat(1024).into_bytes();
        let mut encoded = Vec::new();
        for (header, bytes) in frames(&logical, cap) {
            assert!(header.len() + bytes.len() <= cap);
            encoded.extend_from_slice(&header);
            encoded.extend_from_slice(bytes);
        }
        assert_eq!(read(encoded.as_slice(), usize::MAX).unwrap(), logical);
        assert!(read(encoded.as_slice(), logical.len() - 1).is_err());
        assert!(read(&encoded[..encoded.len() - 1], usize::MAX).is_err());
        assert!(read(&encoded[cap..], usize::MAX).is_err());
        encoded[HEADER_BYTES] ^= 1;
        assert!(read(encoded.as_slice(), usize::MAX).is_err());
        let plain = b"{\"v\":6}";
        assert_eq!(read(plain.as_slice(), usize::MAX).unwrap(), plain);
    }
}
