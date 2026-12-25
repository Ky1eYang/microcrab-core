use super::*;
use crate::ir::RecoveryWrite;
use crate::ir::{EvidenceSlotRef, EvidenceSourceKind};
use microcrab_session::runtime::journal::{
    EvidenceRef, FileVersions, MAX_EVIDENCE_BLOB_BYTES, MutationLedger,
    file_versions_types::{Entry, FileVersionHeader},
};
use std::{collections::BTreeMap, sync::atomic::Ordering};

#[derive(Default)]
pub(super) struct RecoveryCache {
    versions: Mutex<Option<FileVersions>>,
    ledger: Mutex<Option<MutationLedger>>,
}

impl RuntimeJournalBackend {
    fn require_session(&self, sid: &str) -> Result<(), Error> {
        if sid != self.session_id {
            return Err(Error::denied("recovery session mismatch"));
        }
        Ok(())
    }
    pub(super) async fn recovery_bytes(&self, digest: Digest32) -> Result<Vec<u8>, Error> {
        let bytes = self
            .storage
            .get_bytes(&self.domain(), digest)
            .await
            .map_err(map_store_error)?
            .ok_or_else(|| Error::audit("missing recovery content"))?;
        if Digest32::of_bytes(&bytes) != digest {
            return Err(Error::audit("corrupt recovery content"));
        }
        Ok(bytes)
    }

    pub async fn load_file_versions(&self) -> Result<Option<FileVersions>, Error> {
        let Some(data) = self
            .storage
            .read_recovery(&self.owner_scope()?, &self.session_id, true)
            .await
            .map_err(map_store_error)?
        else {
            return Ok(None);
        };
        let row = data.state;
        if row.version_rev == 0 {
            return Ok(None);
        }
        let header = FileVersionHeader {
            session: self.session_id.clone(),
            revision: row.version_rev,
            generation: row.generation,
            salt: row
                .salt
                .parse()
                .map_err(|_| Error::audit("invalid file-version salt"))?,
            authority: row
                .authority_bytes
                .as_deref()
                .map(serde_json::from_slice)
                .transpose()?,
        };
        let mut entries = BTreeMap::<String, Entry>::new();
        for (alias, digest) in data.versions {
            let key: String = serde_json::from_str(&alias)?;
            let entry = serde_json::from_slice(&self.recovery_bytes(digest).await?)?;
            if entries.insert(key, entry).is_some() {
                return Err(Error::audit("duplicate version alias"));
            }
        }
        let versions = FileVersions::from_parts(header, entries);
        versions.validate(&self.session_id)?;
        Ok(Some(versions))
    }

    pub async fn store_file_versions(&self, sid: &str, next: FileVersions) -> Result<(), Error> {
        self.require_session(sid)?;
        let mut cache = self.recovery_cache.versions.lock().await;
        if cache.is_none() {
            *cache = self.load_file_versions().await?;
        }
        let entries = if let Some(prior) = cache.as_ref() {
            if &next == prior {
                return Ok(());
            }
            next.check_incremental_successor(sid, prior)?
                .ok_or_else(|| Error::protocol("invalid file-version successor"))?
        } else {
            next.check_successor(sid, None)?;
            next.entries()
                .iter()
                .map(|(a, e)| (a.clone(), e.clone()))
                .collect()
        };
        // A collision alias can contain NUL, which PostgreSQL text excludes.
        let mut changed = Vec::with_capacity(entries.len());
        for (key, entry) in entries {
            changed.push((serde_json::to_string(&key)?, serde_json::to_vec(&entry)?));
        }
        let header = next.header();
        let authority_bytes = header
            .authority
            .map(|a| serde_json::to_vec(&a))
            .transpose()
            .map_err(|e| Error::Config(e.to_string().into()))?;
        let update = RecoveryWrite::Versions {
            session_id: header.session,
            revision: header.revision,
            generation: header.generation,
            salt: header.salt.to_string(),
            authority_bytes,
            changed,
        };
        *cache = None;
        self.storage
            .write_recovery(&self.owner_scope()?, sid, update)
            .await
            .map_err(map_store_error)?;
        *cache = Some(next);
        Ok(())
    }

    pub async fn load_mutation_ledger(&self) -> Result<Option<MutationLedger>, Error> {
        let Some(data) = self
            .storage
            .read_recovery(&self.owner_scope()?, &self.session_id, false)
            .await
            .map_err(map_store_error)?
        else {
            return Ok(None);
        };
        if data.state.rev == 0 {
            return Ok(None);
        }
        let mut value: MutationLedger =
            serde_json::from_slice(&self.recovery_bytes(data.state.ledger).await?)?;
        if value.revision != data.state.rev || !value.irreversible_barriers.is_empty() {
            return Err(Error::audit("mutation ledger header mismatch"));
        }
        for (seq, barrier) in data.barriers {
            if seq != value.irreversible_barriers.len() as u64 {
                return Err(Error::audit("mutation barrier sequence gap"));
            }
            value.irreversible_barriers.push(barrier);
        }
        value.validate(&self.session_id)?;
        Ok(Some(value))
    }

    pub async fn store_mutation_ledger(
        &self,
        sid: &str,
        mut next: MutationLedger,
    ) -> Result<(), Error> {
        self.require_session(sid)?;
        let mut cache = self.recovery_cache.ledger.lock().await;
        if cache.is_none() {
            *cache = self.load_mutation_ledger().await?;
        }
        if !next.check_successor(sid, cache.as_ref())? {
            return Ok(());
        }
        let old = cache
            .as_ref()
            .map_or(&[][..], |l| l.irreversible_barriers.as_slice());
        if !next.irreversible_barriers.starts_with(old) {
            return Err(Error::protocol("cannot replace mutation barriers"));
        }
        let barriers = std::mem::take(&mut next.irreversible_barriers);
        let update = RecoveryWrite::Ledger {
            expected: next.revision - 1,
            body: serde_json::to_vec(&next)?,
            start: old.len() as u64,
            barriers: barriers[old.len()..].to_vec(),
        };
        next.irreversible_barriers = barriers;
        *cache = None;
        self.storage
            .write_recovery(&self.owner_scope()?, sid, update)
            .await
            .map_err(map_store_error)?;
        *cache = Some(next);
        Ok(())
    }
    pub async fn put_evidence(&self, data: Vec<u8>) -> Result<EvidenceRef, Error> {
        if data.len() > MAX_EVIDENCE_BLOB_BYTES {
            return Err(Error::Limit(
                "mutation evidence blob exceeds byte limit".into(),
            ));
        }
        let digest = Digest32::of_bytes(&data);
        let reference = EvidenceRef {
            sha256: digest.to_hex(),
            length: data.len() as u64,
        };
        let slot = EvidenceSlotRef {
            owner: self.owner.clone(),
            session_id: self.session_id.clone(),
            source_kind: EvidenceSourceKind::Ledger,
            source_id: reference.sha256.clone(),
            slot: "body".into(),
            digest,
            length: reference.length,
        };
        if self
            .storage
            .get_evidence(
                &self.owner_scope()?,
                &self.session_id,
                slot.source_kind,
                &slot.source_id,
                &slot.slot,
            )
            .await
            .map_err(map_store_error)?
            .is_some()
        {
            if self.get_evidence(&reference.sha256).await? != data {
                return Err(Error::protocol("evidence digest collision"));
            }
        } else {
            self.storage
                .put_evidence(slot, &data)
                .await
                .map_err(map_store_error)?;
        }
        let _ = self
            .reserved_evidence
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(reference.length))
            });
        Ok(reference)
    }
    pub async fn get_evidence(&self, sha256: &str) -> Result<Vec<u8>, Error> {
        let digest = Digest32::from_hex(sha256).map_err(map_store_error)?;
        let slot = self
            .storage
            .get_evidence(
                &self.owner_scope()?,
                &self.session_id,
                EvidenceSourceKind::Ledger,
                sha256,
                "body",
            )
            .await
            .map_err(map_store_error)?
            .ok_or_else(|| Error::audit("missing evidence reference"))?;
        if slot.digest != digest || slot.length > MAX_EVIDENCE_BLOB_BYTES as u64 {
            return Err(Error::audit("evidence reference mismatch"));
        }
        let data = self.recovery_bytes(digest).await?;
        if slot.length != data.len() as u64 {
            return Err(Error::audit("evidence length mismatch"));
        }
        Ok(data)
    }
}
