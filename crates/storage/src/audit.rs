//! Canonical audit bytes belong to Creator. This handle owns async persistence
//! over `RuntimeStoragePort` (`Memory`, `File`, `Sqlite`, `Postgres`).
use crate::bodies;
use crate::ir::{
    AUDIT_BODIES, ContentDomain, DEFAULT_CONTENT_FRAME_BYTES, Digest32, EventDetails,
    MemoryStorageInstance, OwnerScope, RuntimeStoragePort, SegmentedEvent, SessionScope,
    SessionStateKind, StoreError, StreamKey, StreamKind, map_store_error, map_stream_write_error,
    now_ms,
};
use microcrab_session::Error;
use std::sync::Arc;

pub const DEFAULT_MAX_FRAME_BYTES: usize = microcrab_protocol::application::MAX_FRAME_BYTES;
pub const MIN_MAX_FRAME_BYTES: usize = 1024;

/// Owner and root are checked on every read, including detached child inspection.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AuditScope {
    pub owner: String,
    pub root_session: String,
    pub session: String,
}

impl AuditScope {
    pub fn new(owner: &str, root_session: &str, session: &str) -> Self {
        Self {
            owner: owner.into(),
            root_session: root_session.into(),
            session: session.into(),
        }
    }
}

/// Async durable audit stream handle bound to one scoped `RuntimeStoragePort`.
#[derive(Clone)]
pub struct AuditHandle {
    storage: Arc<dyn RuntimeStoragePort>,
    scope: AuditScope,
    ledger: String,
}

impl std::fmt::Debug for AuditHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditHandle")
            .field("scope", &self.scope)
            .field("ledger", &self.ledger)
            .finish()
    }
}

impl From<&AuditHandle> for AuditHandle {
    fn from(handle: &AuditHandle) -> Self {
        handle.clone()
    }
}

impl AuditHandle {
    pub fn new(storage: Arc<dyn RuntimeStoragePort>, scope: AuditScope) -> Self {
        Self {
            storage,
            scope,
            ledger: String::new(),
        }
    }

    pub fn with_ledger(
        storage: Arc<dyn RuntimeStoragePort>,
        scope: AuditScope,
        ledger: impl Into<String>,
    ) -> Self {
        Self {
            storage,
            scope,
            ledger: ledger.into(),
        }
    }

    /// Create an ephemeral in-memory audit handle backed by a fresh `MemoryStorageInstance`.
    pub fn ephemeral(session_id: &str) -> Self {
        let memory = Arc::new(MemoryStorageInstance::new(
            "ephemeral",
            DEFAULT_CONTENT_FRAME_BYTES,
        ));
        let _ = memory.ensure_ephemeral_session(SessionScope {
            owner: "ephemeral".into(),
            root_session: session_id.into(),
            session_id: session_id.into(),
            parent_session: None,
            project_id: None,
        });
        Self::new(memory, AuditScope::new("ephemeral", session_id, session_id))
    }

    pub fn storage(&self) -> &Arc<dyn RuntimeStoragePort> {
        &self.storage
    }

    pub fn scope(&self) -> &AuditScope {
        &self.scope
    }

    pub fn key(&self) -> StreamKey {
        StreamKey {
            owner: self.scope.owner.clone(),
            session_id: self.scope.session.clone(),
            kind: StreamKind::Audit,
            ledger: self.ledger.clone(),
        }
    }

    fn domain(&self) -> ContentDomain {
        ContentDomain::Session {
            owner: self.scope.owner.clone(),
            session_id: self.scope.session.clone(),
        }
    }

    // Stream keys carry owner and Session but not the authorized root.
    // Validate the immutable root binding before accessing a child stream.
    async fn scoped_state(&self) -> Result<Option<SessionStateKind>, Error> {
        let owner = OwnerScope::new(&self.scope.owner).map_err(map_store_error)?;
        match self
            .storage
            .get_session_scope(&owner, &self.scope.session)
            .await
        {
            Ok(Some((scope, state)))
                if scope.root_session == self.scope.root_session
                    && scope.owner == self.scope.owner
                    && scope.session_id == self.scope.session =>
            {
                Ok(Some(state))
            }
            Ok(_) | Err(StoreError::DeniedScope(_)) => Ok(None),
            Err(error) => Err(map_store_error(error)),
        }
    }

    async fn readable(&self) -> Result<bool, Error> {
        Ok(matches!(
            self.scoped_state().await?,
            Some(SessionStateKind::Ready | SessionStateKind::Creating)
        ))
    }

    /// Read-only committed sequence witness. Never creates streams or schemas.
    pub async fn revision(&self) -> Result<Option<u64>, Error> {
        if !self.readable().await? {
            return Ok(None);
        }
        let head = crate::ir::StreamPort::get_head(&*self.storage, &self.key())
            .await
            .map_err(map_store_error)?;
        Ok(head.map(|h| h.seq))
    }

    /// Page canonical hydrated audit event bytes after `after_seq`.
    /// Returns `Ok(None)` if the session is unreadable or (at `after_seq == 0`) has no head.
    pub async fn read_events_page(
        &self,
        after_seq: u64,
        limit: usize,
    ) -> Result<Option<Vec<(u64, Vec<u8>)>>, Error> {
        if !self.readable().await? {
            return Ok(None);
        }
        let key = self.key();
        if after_seq == 0
            && crate::ir::StreamPort::get_head(&*self.storage, &key)
                .await
                .map_err(map_store_error)?
                .is_none()
        {
            return Ok(None);
        }
        let domain = self.domain();
        let events = self
            .storage
            .read_events(&key, after_seq, limit)
            .await
            .map_err(map_store_error)?;
        let mut out = Vec::with_capacity(events.len());
        for ev in events {
            let bytes = self
                .storage
                .get_bytes(&domain, ev.body)
                .await
                .map_err(map_store_error)?
                .ok_or_else(|| Error::audit("audit event body missing from contents"))?;
            if Digest32::of_bytes(&bytes) != ev.body {
                return Err(Error::audit("audit event body digest mismatch"));
            }
            let record = match ev.event_kind.as_str() {
                AUDIT_BODIES => bodies::hydrate(self.storage.as_ref(), &domain, &bytes).await?,
                "audit" => bytes,
                _ => return Err(Error::audit("unsupported audit event encoding")),
            };
            if Digest32::of_bytes(&record) != ev.input_hash {
                return Err(Error::audit("audit event input digest mismatch"));
            }
            out.push((ev.seq, record));
        }
        Ok(Some(out))
    }

    /// Exact expected-head append with nested-body deduplication inside one transaction.
    pub async fn append(
        &self,
        expected_sequence: u64,
        expected_hash: Option<&str>,
        sequence: u64,
        hash: &str,
        record: &[u8],
    ) -> Result<(), Error> {
        match self.scoped_state().await? {
            Some(SessionStateKind::Retired | SessionStateKind::Retiring) => {
                return Err(Error::Closed);
            }
            None => return Err(Error::denied("Audit session scope mismatch")),
            _ => {}
        }
        let key = self.key();
        let origin = format!("seq:{sequence}");
        let input_hash = Digest32::of_bytes(record);
        let prev_hash = expected_hash.and_then(|h| Digest32::from_hex(h).ok());
        let record_hash = Digest32::from_hex(hash).ok();
        let occurred_ms = now_ms();
        let mut segments = bodies::Segments::default();
        let envelope = bodies::split(record, &mut segments)?;
        self.storage
            .append_segmented_event(SegmentedEvent {
                key,
                expected_seq: expected_sequence,
                origin,
                input_hash,
                envelope_bytes: envelope.as_deref().unwrap_or(record),
                extra_blobs: segments.into_bytes(),
                occurred_ms,
                details: EventDetails::Audit {
                    prev_hash,
                    record_hash,
                    segmented: envelope.is_some(),
                },
            })
            .await
            .map_err(map_stream_write_error)?;
        Ok(())
    }
}
