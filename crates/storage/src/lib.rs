//! Creator-owned durable records and history backends shared by Python and server.
//! Runtime recovery remains authoritative for Host restoration; history selection
//! is published only after the Journal acknowledgement of successful recovery.
#![forbid(unsafe_code)]
pub mod audit;
pub mod configuration;
pub mod dialogue_reply;
pub mod directory;
pub mod display;
pub mod execution;
#[cfg(any(feature = "storage-file", feature = "storage-sqlite"))]
mod record_frames;
#[cfg(feature = "storage-file")]
mod fs_atomic;
#[cfg(feature = "storage-file")]
mod wal;
pub mod history;
mod lease;
pub mod library;
#[cfg(feature = "storage-sqlite")]
mod sqlite;
pub mod teamwork;

#[cfg(feature = "storage-file")]
pub use directory::FileDirectory;
#[cfg(feature = "storage-sqlite")]
pub use directory::SqliteDirectory;
pub use directory::{Directory, ModelSelection, OperationRecord, RECORD_VERSION, SessionRecord};
#[cfg(feature = "storage-file")]
pub use library::FilePersonalLibrary;
#[cfg(feature = "storage-sqlite")]
pub use library::SqlitePersonalLibrary;
pub use library::{LibraryLimits, LibraryObjectRecord, PersonalLibrary};
#[cfg(feature = "storage-file")]
pub use teamwork::FileTeamworkStore;
#[cfg(feature = "storage-sqlite")]
pub use teamwork::SqliteTeamworkStore;
pub use teamwork::{TeamworkMember, TeamworkRecord, TeamworkStore};

pub use history::{AuditAnchor, CreatorJournal, JournalCursor, Travel};

pub mod usage;
