//! Owner-scoped creator metadata, independent of Journal HEAD and raw audit data.
//! Caller identity is already verified; IDs are map/SQL keys, never filesystem paths.
use async_trait::async_trait;
use microcrab_permission::{Permission, PermissionConfig};
use microcrab_session::Error;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[cfg(feature = "storage-file")]
mod file;
#[cfg(feature = "storage-file")]
pub use file::FileDirectory;
#[cfg(feature = "storage-sqlite")]
mod sqlite;
#[cfg(feature = "storage-sqlite")]
pub use sqlite::SqliteDirectory;
#[cfg(test)]
mod tests;

pub const RECORD_VERSION: u32 = 1;

#[cfg(any(feature = "storage-file", feature = "storage-sqlite"))]
fn default_frame_bytes() -> usize {
    microcrab_protocol::application::MAX_FRAME_BYTES
}

#[cfg(any(feature = "storage-file", feature = "storage-sqlite"))]
fn validate_frame_bytes(cap: usize) -> Result<(), Error> {
    if cap < 1024 {
        return Err(Error::config("directory max_frame_bytes must be at least 1024"));
    }
    Ok(())
}

/// Public provider catalog identity; connection settings remain creator configuration.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ModelSelection {
    pub provider_id: String,
    pub model: String,
    #[serde(default)]
    pub variant: Option<String>,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct SessionRecord {
    pub version: u32,
    pub id: String,
    pub owner: String,
    pub title: String,
    /// `None` is the explicit projectless namespace; legacy strings deserialize as `Some`.
    #[serde(default)]
    pub project_id: Option<String>,
    pub project_root: String,
    pub agent: Option<String>,
    pub mode: Option<String>,
    #[serde(default)]
    pub model_selection: Option<ModelSelection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_compaction: Option<microcrab_session::context::AutoCompactionPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_config: Option<microcrab_session::context::system::PromptConfig>,
    /// Creation operation awaiting its first admitted Guest resolution. Missing
    /// legacy prompts are not permission to resolve or rewrite a frozen record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_resolution: Option<String>,
    pub permissions: Vec<Permission>,
    pub review: bool,
    pub revision: u64,
    pub archived: bool,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}
impl<'de> Deserialize<'de> for SessionRecord {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawSessionRecord {
            version: u32,
            id: String,
            owner: String,
            title: String,
            #[serde(default)]
            project_id: Option<String>,
            project_root: String,
            agent: Option<String>,
            mode: Option<String>,
            #[serde(default)]
            model_selection: Option<ModelSelection>,
            #[serde(default)]
            auto_compaction: Option<microcrab_session::context::AutoCompactionPolicy>,
            #[serde(default)]
            prompt_config: Option<microcrab_session::context::system::PromptConfig>,
            #[serde(default)]
            pending_resolution: Option<String>,
            permissions: Vec<Permission>,
            review: bool,
            #[serde(default, deserialize_with = "microcrab_permission::reject_retired_review_model")]
            #[allow(dead_code)]
            review_model: (),
            revision: u64,
            archived: bool,
            created_at_ms: u64,
            updated_at_ms: u64,
        }
        let raw = RawSessionRecord::deserialize(deserializer)?;
        Ok(Self {
            version: raw.version,
            id: raw.id,
            owner: raw.owner,
            title: raw.title,
            project_id: raw.project_id,
            project_root: raw.project_root,
            agent: raw.agent,
            mode: raw.mode,
            model_selection: raw.model_selection,
            auto_compaction: raw.auto_compaction,
            prompt_config: raw.prompt_config,
            pending_resolution: raw.pending_resolution,
            permissions: raw.permissions,
            review: raw.review,
            revision: raw.revision,
            archived: raw.archived,
            created_at_ms: raw.created_at_ms,
            updated_at_ms: raw.updated_at_ms,
        })
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OperationRecord {
    pub version: u32,
    pub id: String,
    pub session_id: String,
    pub owner: String,
    pub method: String,
    pub payload_hash: String,
    pub status: String,
    pub result: Option<Value>,
    pub revision: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// Final creator publication after Runtime has acknowledged its durable Journal
/// cursor. Backends atomically replace session metadata and the terminal receipt;
/// a supplied cursor additionally fences the selected history pointer.
#[derive(Clone, Debug)]
pub struct OperationSettlement {
    pub expected_session_revision: u64,
    pub session: SessionRecord,
    pub expected_operation_revision: u64,
    pub operation: OperationRecord,
    pub journal_cursor: Option<crate::history::JournalCursor>,
}
impl OperationSettlement {
    pub(crate) fn validate(&self, owner: &str) -> Result<(), Error> {
        identity(owner)?;
        self.session.validate()?;
        self.operation.validate()?;
        if self.session.owner != owner
            || self.operation.owner != owner
            || self.operation.session_id != self.session.id
            || matches!(self.operation.status.as_str(), "accepted" | "running")
        {
            return Err(conflict());
        }
        if let Some(cursor) = &self.journal_cursor {
            if cursor.session_id != self.session.id {
                return Err(conflict());
            }
            crate::history::valid_hash(&cursor.checkpoint_id)?;
        }
        Ok(())
    }
    pub(crate) fn check(
        &self,
        owner: &str,
        session: &SessionRecord,
        operation: &OperationRecord,
    ) -> Result<(), Error> {
        self.validate(owner)?;
        session.replacement(owner, self.expected_session_revision, &self.session)?;
        operation.replacement(owner, self.expected_operation_revision, &self.operation)
    }
}

/// Owner-scoped listing fact. Unavailable records remain durable and cannot be
/// mistaken for absent sessions or admitted as current configuration.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "availability", rename_all = "snake_case")]
#[expect(
    clippy::large_enum_variant,
    reason = "Public listing entries retain their compatible inline SessionRecord representation"
)]
pub enum SessionEntry {
    Available { record: SessionRecord },
    Unavailable { id: String, reason: String },
}

#[async_trait]
pub trait Directory: Send + Sync {
    /// Embedding applications may report this count at startup without exposing
    /// identities or bodies whose ownership cannot be established.
    async fn unavailable_unowned_count(&self) -> Result<usize, Error> {
        Ok(0)
    }

    /// Storage backends override this to isolate incompatible records. Other
    /// embedders retain their existing all-or-error contract by default.
    async fn list_entries(&self, owner: &str) -> Result<Vec<SessionEntry>, Error> {
        Ok(self
            .list(owner)
            .await?
            .into_iter()
            .map(|record| SessionEntry::Available { record })
            .collect())
    }
    /// Resolve the validated owner of one exact globally indexed Session id.
    /// This is a routing selector, never authentication or permission to read a Session.
    /// Embedders without an exact index fail explicitly rather than scanning owners.
    async fn session_owner(&self, _id: &str) -> Result<Option<String>, Error> {
        Err(Error::config(
            "directory does not support exact Session owner lookup",
        ))
    }
    async fn get(&self, owner: &str, id: &str) -> Result<Option<SessionRecord>, Error>;
    async fn list(&self, owner: &str) -> Result<Vec<SessionRecord>, Error>;
    async fn create(&self, record: SessionRecord) -> Result<SessionRecord, Error>;
    async fn replace(
        &self,
        owner: &str,
        expected_revision: u64,
        record: SessionRecord,
    ) -> Result<SessionRecord, Error>;
    async fn get_operation(&self, owner: &str, id: &str) -> Result<Option<OperationRecord>, Error>;
    async fn list_operations(
        &self,
        owner: &str,
        session_id: &str,
    ) -> Result<Vec<OperationRecord>, Error>;
    async fn create_operation(&self, record: OperationRecord) -> Result<OperationRecord, Error>;
    async fn replace_operation(
        &self,
        owner: &str,
        expected_revision: u64,
        record: OperationRecord,
    ) -> Result<OperationRecord, Error>;
    async fn settle_operation(
        &self,
        owner: &str,
        settlement: OperationSettlement,
    ) -> Result<(SessionRecord, OperationRecord), Error>;
    /// Irreversibly remove one session record and every operation receipt that
    /// belongs to it. Session directory bytes stay with the caller: this owns
    /// directory metadata only and returns the removed receipt count.
    async fn remove(&self, owner: &str, id: &str, expected_revision: u64) -> Result<usize, Error>;
    async fn close(&self) -> Result<(), Error>;
}
fn invalid() -> Error {
    Error::config("invalid creator directory record")
}
pub(crate) fn conflict() -> Error {
    Error::Protocol("creator directory revision or ownership conflict".into())
}
fn text(value: &str, max: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max && !value.contains('\0')
}
pub(crate) fn identity(value: &str) -> Result<(), Error> {
    if text(value, 1024) {
        Ok(())
    } else {
        Err(invalid())
    }
}
pub(crate) fn decode_session(bytes: &[u8]) -> Result<SessionRecord, Error> {
    let value: Value = serde_json::from_slice(bytes)?;
    if let Some(rules) = value.get("permissions").and_then(Value::as_array) {
        for (index, rule) in rules.iter().enumerate() {
            // These schema identifiers are trusted labels, never rule values.
            // Report before serde's quoted unknown-field text is sanitized.
            for field in [
                "capability",
                "resource",
                "arguments",
                "operation_arguments",
                "conditions",
            ] {
                if rule
                    .as_object()
                    .is_some_and(|object| object.contains_key(field))
                {
                    return Err(Error::Config(format!(
                        "session.permissions rule index {index} contains unsupported legacy field {field}; current rules use tool, args and action"
                    ).into()));
                }
            }
            serde_json::from_value::<Permission>(rule.clone()).map_err(|error| {
                Error::Config(format!("session.permissions[{index}]: {error}").into())
            })?;
        }
    }
    Ok(serde_json::from_value(value)?)
}

impl SessionRecord {
    pub fn validate(&self) -> Result<(), Error> {
        if self.version != RECORD_VERSION
            || self.revision > i64::MAX as u64
            || !text(&self.id, 256)
            || !text(&self.owner, 1024)
            || self.title.len() > 4096
            || self.title.contains('\0')
            || self.project_id.as_ref().is_some_and(|id| !text(id, 256))
            || !text(&self.project_root, 32768)
            || self.updated_at_ms < self.created_at_ms
            || self.agent.as_ref().is_some_and(|value| !text(value, 256))
            || self.mode.as_ref().is_some_and(|value| !text(value, 256))
            || self.pending_resolution.as_ref().is_some_and(|operation| {
                !text(operation, 256)
                    || self.agent.is_none()
                    || self.mode.is_none()
                    || self.prompt_config.is_some()
            })
        {
            return Err(invalid());
        }
        if self.model_selection.as_ref().is_some_and(|selection| {
            !text(&selection.provider_id, 256)
                || !text(&selection.model, 1024)
                || selection
                    .variant
                    .as_ref()
                    .is_some_and(|value| !text(value, 64))
        }) {
            return Err(invalid());
        }
        if let Some(config) = &self.prompt_config {
            config.validate()?;
        }
        if let Some(policy) = &self.auto_compaction {
            policy.validate().map_err(|_| invalid())?;
        }
        microcrab_permission::validate(&PermissionConfig {
            agent: self.agent.clone().unwrap_or_default(),
            mode: self.mode.clone().unwrap_or_default(),
            overrides: self.permissions.clone(),
            review: self.review,
            ..Default::default()
        })
        .map_err(|error| Error::Config(format!("stored session permissions: {error}").into()))?;
        Ok(())
    }
    pub(crate) fn replacement(&self, owner: &str, revision: u64, next: &Self) -> Result<(), Error> {
        next.validate()?;
        let valid_prompt_transition = match &self.pending_resolution {
            Some(operation) => {
                self.agent == next.agent
                    && self.mode == next.mode
                    && match &next.pending_resolution {
                        Some(pending) => pending == operation,
                        None => next.prompt_config.is_some(),
                    }
            }
            None => next.pending_resolution.is_none() && self.prompt_config == next.prompt_config,
        };
        if self.owner != owner
            || next.owner != owner
            || self.id != next.id
            || self.revision != revision
            || revision.checked_add(1) != Some(next.revision)
            || self.project_id != next.project_id
            || self.project_root != next.project_root
            || !valid_prompt_transition
            || self.created_at_ms != next.created_at_ms
            || next.updated_at_ms < self.updated_at_ms
        {
            return Err(conflict());
        }
        Ok(())
    }
}
impl OperationRecord {
    pub fn validate(&self) -> Result<(), Error> {
        if self.version != RECORD_VERSION
            || self.revision > i64::MAX as u64
            || !text(&self.id, 256)
            || !text(&self.session_id, 256)
            || !text(&self.owner, 1024)
            || !text(&self.method, 256)
            || self.updated_at_ms < self.created_at_ms
            || (!matches!(
                self.status.as_str(),
                "accepted"
                    | "running"
                    | "completed"
                    | "cancelled"
                    | "failed"
                    | "interrupted"
                    | "unknown"
            ) && !(self.method == "history.travel"
                && matches!(
                    self.status.as_str(),
                    "recovery_pending" | "applied" | "rejected"
                )))
        {
            return Err(invalid());
        }
        crate::history::valid_hash(&self.payload_hash)?;
        Ok(())
    }
    pub(crate) fn replacement(&self, owner: &str, revision: u64, next: &Self) -> Result<(), Error> {
        next.validate()?;
        if self.owner != owner
            || next.owner != owner
            || self.id != next.id
            || self.session_id != next.session_id
            || self.method != next.method
            || self.payload_hash != next.payload_hash
            || self.revision != revision
            || revision.checked_add(1) != Some(next.revision)
            || self.created_at_ms != next.created_at_ms
            || next.updated_at_ms < self.updated_at_ms
        {
            return Err(conflict());
        }
        // Terminal receipts are immutable; clients retry by reading the receipt.
        if !matches!(self.status.as_str(), "accepted" | "running")
            && !(self.method == "history.travel" && self.status == "recovery_pending")
        {
            return Err(conflict());
        }
        if self.status == "running" && next.status == "accepted" {
            return Err(conflict());
        }
        Ok(())
    }
}
