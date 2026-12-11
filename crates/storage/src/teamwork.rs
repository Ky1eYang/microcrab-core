//! Owner-scoped application-level Teamwork persistence independent of Session/Project.
use async_trait::async_trait;
use microcrab_session::Error;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[cfg(feature = "storage-file")]
mod file;
#[cfg(feature = "storage-file")]
pub use file::FileTeamworkStore;
#[cfg(feature = "storage-sqlite")]
mod sqlite;
#[cfg(feature = "storage-sqlite")]
pub use sqlite::SqliteTeamworkStore;
#[cfg(test)]
mod tests;

pub const TEAMWORK_RECORD_VERSION: u32 = 1;
pub const MAX_TEAMWORK_MEMBERS: usize = 16;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TeamworkMember {
    pub alias: String,
    pub project_id: String,
    pub session_id: String,
    #[serde(default)]
    pub role_summary: String,
    pub speaker_identity: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TeamworkRecord {
    pub version: u32,
    pub id: String,
    pub owner: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub host_project_id: String,
    pub teamwork_session_id: String,
    #[serde(default)]
    pub members: Vec<TeamworkMember>,
    pub revision: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

pub(crate) fn valid_teamwork_id(id: &str) -> bool {
    id.strip_prefix("tw_")
        .is_some_and(|hex| hex.len() == 16 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

pub(crate) fn valid_alias(alias: &str) -> bool {
    let mut bytes = alias.bytes();
    alias.len() <= 64
        && bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

pub(crate) fn valid_speaker_identity(identity: &str) -> bool {
    let mut bytes = identity.bytes();
    identity.len() <= 64
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

pub(crate) fn validate_identity(label: &str, value: &str, max: usize) -> Result<(), Error> {
    if value.is_empty() || value.len() > max || value.contains('\0') {
        return Err(Error::Config(
            format!("teamwork {label} is empty or exceeds its identity bound").into(),
        ));
    }
    Ok(())
}

pub(crate) fn conflict() -> Error {
    Error::Protocol("teamwork revision conflict; reload before saving".into())
}

impl TeamworkMember {
    pub fn validate(&self) -> Result<(), Error> {
        if !valid_alias(&self.alias) {
            return Err(Error::config(
                "teamwork member alias must match [a-zA-Z][a-zA-Z0-9_-]{0,63}",
            ));
        }
        validate_identity("member project_id", &self.project_id, 256)?;
        validate_identity("member session_id", &self.session_id, 256)?;
        if self.role_summary.len() > 512 || self.role_summary.contains('\0') {
            return Err(Error::config(
                "teamwork member role_summary exceeds 512 UTF-8 bytes",
            ));
        }
        if !valid_speaker_identity(&self.speaker_identity) {
            return Err(Error::config("teamwork member speaker_identity is invalid"));
        }
        Ok(())
    }
}

impl TeamworkRecord {
    pub fn validate(&self) -> Result<(), Error> {
        if self.version != TEAMWORK_RECORD_VERSION {
            return Err(Error::config("unsupported teamwork record version"));
        }
        if !valid_teamwork_id(&self.id) {
            return Err(Error::config("invalid teamwork id"));
        }
        validate_identity("owner", &self.owner, 1024)?;
        if self.name.trim().is_empty() || self.name.len() > 128 || self.name.contains('\0') {
            return Err(Error::config("teamwork name must be 1..=128 non-blank bytes"));
        }
        if self.description.len() > 1024 || self.description.contains('\0') {
            return Err(Error::config(
                "teamwork description exceeds 1024 UTF-8 bytes",
            ));
        }
        validate_identity("host_project_id", &self.host_project_id, 256)?;
        validate_identity("teamwork_session_id", &self.teamwork_session_id, 256)?;
        if self.revision == 0 {
            return Err(Error::config("teamwork revision must be >= 1"));
        }
        if self.members.len() > MAX_TEAMWORK_MEMBERS {
            return Err(Error::config("teamwork exceeds 16 member bindings"));
        }
        let mut aliases = BTreeSet::new();
        let mut sessions = BTreeSet::new();
        for member in &self.members {
            member.validate()?;
            if member.session_id == self.teamwork_session_id {
                return Err(Error::config(
                    "teamwork cannot bind its own coordinator session as a member",
                ));
            }
            if !aliases.insert(member.alias.to_ascii_lowercase()) {
                return Err(Error::config("duplicate teamwork member alias"));
            }
            if !sessions.insert(member.session_id.as_str()) {
                return Err(Error::config("duplicate teamwork member session_id"));
            }
        }
        Ok(())
    }
}

#[async_trait]
pub trait TeamworkStore: Send + Sync {
    async fn list(&self, owner: &str) -> Result<Vec<TeamworkRecord>, Error>;
    async fn get(&self, owner: &str, id: &str) -> Result<Option<TeamworkRecord>, Error>;
    async fn get_by_session(
        &self,
        owner: &str,
        session_id: &str,
    ) -> Result<Option<TeamworkRecord>, Error>;
    async fn create(&self, record: TeamworkRecord) -> Result<TeamworkRecord, Error>;
    async fn replace(
        &self,
        owner: &str,
        expected_revision: u64,
        record: TeamworkRecord,
    ) -> Result<TeamworkRecord, Error>;
    async fn delete(&self, owner: &str, id: &str) -> Result<bool, Error>;
    async fn close(&self) -> Result<(), Error>;
}
