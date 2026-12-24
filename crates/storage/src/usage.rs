//! Async durable append-only consumption stream handle over `RuntimeStoragePort`.
//! Creator owns Usage semantics and accounting folds.
use crate::ir::{
    ContentDomain, Digest32, OwnerScope, RuntimeStoragePort, StreamKey, StreamKind,
    map_store_error, map_stream_write_error, now_ms,
};
use microcrab_session::Error;
use std::collections::HashSet;
use std::sync::Arc;

pub type UsageMetadataCapture = Arc<dyn Fn(&str) -> Option<Vec<u8>> + Send + Sync>;
pub type UsageAppendHook = Arc<dyn Fn() + Send + Sync>;

/// Scoped async handle to a `StreamKind::Usage` stream on any `RuntimeStoragePort`.
#[derive(Clone)]
pub struct UsageStreamHandle {
    storage: Arc<dyn RuntimeStoragePort>,
    owner: String,
    session_id: String,
    ledger: String,
    next_seq: u64,
    checkpoint_seq: u64,
    capture_metrics: Option<UsageMetadataCapture>,
    on_append: Option<UsageAppendHook>,
}

impl UsageStreamHandle {
    pub fn new(
        storage: Arc<dyn RuntimeStoragePort>,
        owner: impl Into<String>,
        session_id: impl Into<String>,
        ledger: impl Into<String>,
    ) -> Self {
        Self {
            storage,
            owner: owner.into(),
            session_id: session_id.into(),
            ledger: ledger.into(),
            next_seq: 0,
            checkpoint_seq: 0,
            capture_metrics: None,
            on_append: None,
        }
    }

    pub fn with_hooks(
        mut self,
        capture_metrics: Option<UsageMetadataCapture>,
        on_append: Option<UsageAppendHook>,
    ) -> Self {
        self.capture_metrics = capture_metrics;
        self.on_append = on_append;
        self
    }

    pub fn owner(&self) -> &str {
        &self.owner
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn ledger(&self) -> &str {
        &self.ledger
    }

    pub fn key(&self) -> StreamKey {
        StreamKey {
            owner: self.owner.clone(),
            session_id: self.session_id.clone(),
            kind: StreamKind::Usage,
            ledger: self.ledger.clone(),
        }
    }

    fn domain(&self) -> ContentDomain {
        ContentDomain::Session {
            owner: self.owner.clone(),
            session_id: self.session_id.clone(),
        }
    }

    pub fn metadata_source(&self) -> Option<UsageMetadataCapture> {
        self.capture_metrics.clone()
    }

    /// Enumerate distinct authorized descendant sessions under this root scope.
    pub async fn descendant_handles(&self) -> Result<Vec<Self>, Error> {
        let owner = OwnerScope::new(self.owner.clone()).map_err(map_store_error)?;
        let scopes = self
            .storage
            .list_session_descendants(&owner, &self.session_id)
            .await
            .map_err(map_store_error)?;
        let mut members = Vec::new();
        let mut seen = HashSet::new();
        for scope in scopes {
            if scope.owner != self.owner
                || scope.root_session != self.session_id
                || !seen.insert(scope.session_id.clone())
            {
                return Err(Error::audit("invalid usage group membership"));
            }
            if scope.session_id != self.session_id {
                members.push(Self::new(
                    self.storage.clone(),
                    self.owner.clone(),
                    scope.session_id,
                    self.ledger.clone(),
                ));
            }
        }
        Ok(members)
    }

    /// Append a usage event together with optional structured Dashboard projection metrics
    /// stored in `stream_events.metrics` within the same transaction.
    pub async fn append_with_metrics(
        &mut self,
        origin: &str,
        bytes: &[u8],
        metrics_bytes: Option<Vec<u8>>,
    ) -> Result<(u64, bool), Error> {
        let key = self.key();
        let expected_seq = self.next_seq;
        let origin = origin.to_owned();
        let input_hash = match &metrics_bytes {
            Some(m) => {
                let mut buf = Vec::with_capacity(8 + bytes.len() + m.len());
                buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
                buf.extend_from_slice(bytes);
                buf.extend_from_slice(m);
                Digest32::of_bytes(&buf)
            }
            None => Digest32::of_bytes(bytes),
        };
        let occurred_ms = now_ms();
        let outcome = self
            .storage
            .append_event(
                key,
                expected_seq,
                origin,
                input_hash,
                bytes,
                "usage".into(),
                None,
                Some(input_hash),
                None,
                occurred_ms,
                metrics_bytes,
                Vec::new(),
                Vec::new(),
                None,
            )
            .await
            .map_err(map_stream_write_error)?;
        self.next_seq = outcome.value.0.seq;
        Ok((outcome.value.1.seq, outcome.replayed))
    }

    pub async fn append_captured(
        &mut self,
        origin: &str,
        bytes: &[u8],
        metrics_bytes: Option<Vec<u8>>,
    ) -> Result<(u64, bool), Error> {
        let out = self
            .append_with_metrics(origin, bytes, metrics_bytes)
            .await?;
        if let Some(cb) = &self.on_append {
            cb();
        }
        Ok(out)
    }

    pub async fn save_checkpoint(&mut self, cursor: u64, payload: &[u8]) -> Result<(), Error> {
        let key = self.key();
        let expected = self.checkpoint_seq;
        self.storage
            .advance_usage_checkpoint(&key, expected, cursor, payload)
            .await
            .map_err(map_stream_write_error)?;
        self.checkpoint_seq = cursor;
        Ok(())
    }

    pub async fn recover_entries(
        &mut self,
    ) -> Result<(Option<(u64, Vec<u8>)>, Vec<(u64, Vec<u8>)>), Error> {
        let key = self.key();
        let domain = self.domain();
        let Some(head) = crate::ir::StreamPort::get_head(&*self.storage, &key)
            .await
            .map_err(map_store_error)?
        else {
            self.next_seq = 0;
            self.checkpoint_seq = 0;
            return Ok((None, Vec::new()));
        };
        let ckpt = match (head.checkpoint_seq, head.checkpoint) {
            (Some(cseq), Some(cdig)) if cseq > 0 && cseq <= head.seq => {
                let bytes = self
                    .storage
                    .get_bytes(&domain, cdig)
                    .await
                    .map_err(map_store_error)?
                    .ok_or_else(|| Error::audit("usage checkpoint missing from contents"))?;
                if Digest32::of_bytes(&bytes) != cdig {
                    return Err(Error::audit("usage checkpoint digest mismatch"));
                }
                Some((cseq, bytes))
            }
            (None, None) => None,
            _ => return Err(Error::audit("invalid usage checkpoint bounds")),
        };
        let mut after = ckpt.as_ref().map_or(0, |(cseq, _)| *cseq);
        let mut suffix = Vec::new();
        while after < head.seq {
            let batch = self
                .storage
                .read_events(&key, after, (head.seq - after).min(512) as usize)
                .await
                .map_err(map_store_error)?;
            if batch.is_empty() {
                return Err(Error::audit("usage suffix ends before the captured head"));
            }
            for ev in batch {
                if ev.key != key || ev.seq != after + 1 || ev.seq > head.seq {
                    return Err(Error::audit("invalid usage suffix position or scope"));
                }
                after = ev.seq;
                let body = self
                    .storage
                    .get_bytes(&domain, ev.body)
                    .await
                    .map_err(map_store_error)?
                    .ok_or_else(|| Error::audit("usage event body missing from contents"))?;
                if Digest32::of_bytes(&body) != ev.body {
                    return Err(Error::audit("usage event body digest mismatch"));
                }
                suffix.push((ev.seq, body));
            }
        }
        self.next_seq = head.seq;
        self.checkpoint_seq = head.checkpoint_seq.unwrap_or(0);
        Ok((ckpt, suffix))
    }
}
