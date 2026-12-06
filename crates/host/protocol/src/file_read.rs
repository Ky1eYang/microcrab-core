//! Sequential file delivery on the exact authenticated native Project Control stream.
use crate::{WebTransportFeatures, WireError};
use std::fmt;

pub const FILE_READ_V1: u32 = 1;

/// The carrier must verify authenticated Project admission on the same stream.
pub fn file_read_v1_negotiated(offer: Option<u32>, acknowledgment: Option<u32>) -> bool {
    offer == Some(FILE_READ_V1) && acknowledgment == offer
}

/// Protobuf-only Pair/Resume offers and Hello acknowledgments.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NativeControlFeatures {
    pub web_transport: WebTransportFeatures,
    pub file_read_version: Option<u32>,
}

#[derive(Clone, PartialEq, Eq)]
pub enum FileReadRequest {
    Open { path: String },
    Pull { offset: u64 },
    Retire,
}

impl fmt::Debug for FileReadRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Open { .. } => formatter.write_str("Open"),
            Self::Pull { offset } => formatter
                .debug_struct("Pull")
                .field("offset", offset)
                .finish(),
            Self::Retire => formatter.write_str("Retire"),
        }
    }
}

#[derive(Debug, Clone)]
pub enum FileReadReply {
    Opened(Result<(), WireError>),
    Pulled {
        offset: u64,
        result: Result<FileReadPart, WireError>,
    },
    /// Acknowledges retirement of the caller's exact identity, including an
    /// Open whose reply the caller did not observe.
    Retired,
}

#[derive(Clone, PartialEq, Eq)]
pub enum FileReadPart {
    Data(Vec<u8>),
    /// The source has reached EOF and its reader has finished cleanup.
    Eof,
}

impl fmt::Debug for FileReadPart {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Data(data) => formatter.debug_tuple("Data").field(&data.len()).finish(),
            Self::Eof => formatter.write_str("Eof"),
        }
    }
}
