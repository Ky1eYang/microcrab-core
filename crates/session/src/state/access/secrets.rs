//! Opaque staged Secret writes composed with an application-owned interaction claim.
//! This guard owns the existing variable queue fence; it creates no second store.
use super::{State, VariableCommit, VariableWitness, Variables, Writer};
use crate::Error;
use crate::state::endpoint::{VariableEndpoint, VariableFence};
use std::{collections::BTreeMap, sync::Arc};
#[cfg(test)]
mod tests;

/// An unpublished Secret-only candidate. Dropping it aborts without writing.
///
/// The caller must reserve the exact pending human interaction before preparation,
/// commit once, and retain that reservation through public receipt publication.
/// A failed public receipt after commit must never replay the Secret write.
#[must_use = "drop aborts the prepared Secret write"]
pub struct PreparedSecretWrite {
    state: State,
    endpoint: Arc<VariableEndpoint>,
    expected: VariableWitness,
    references_revision: u64,
    candidate: Variables,
    vault_values: BTreeMap<String, String>,
    _fence: VariableFence,
}
impl std::fmt::Debug for PreparedSecretWrite {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PreparedSecretWrite")
            .finish_non_exhaustive()
    }
}
impl PreparedSecretWrite {
    /// Publish the complete batch once. No plaintext appears in the acknowledgement.
    pub fn commit(self) -> Result<VariableCommit, Error> {
        self.endpoint.ensure_open()?;
        let mut live = self
            .state
            .inner
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        // Shutdown and replacement may invalidate a prepared candidate. An ordinary
        // queued variable write cannot pass the retained fence.
        self.endpoint.ensure_open()?;
        if live.witness() != self.expected || live.references.revision != self.references_revision {
            return Err(Error::VariableConflict);
        }
        // Mirror Client-submitted secret values into VaultSecretStore so they survive
        // 261227-13 hibernation inside the authenticated VaultCipherBox envelope.
        let vault_ctx = live.vault_context.clone();
        let mut vault_candidate = live.snapshot.vault_store.clone();
        for (key, value) in &self.vault_values {
            vault_candidate.upsert_named_secret(
                key,
                value.as_bytes(),
                super::super::vault::SecretOrigin::Client,
                &vault_ctx,
            )?;
        }
        let changed = live.snapshot.variables != self.candidate;
        if changed {
            let next = live.variables_revision.checked_add(1).ok_or_else(|| {
                crate::budget::reject(crate::LimitKind::Arithmetic, "variable revision overflow")
            })?;
            live.snapshot.variables = self.candidate.clone();
            live.variables_revision = next;
        }
        live.snapshot.vault_store = vault_candidate;
        Ok(VariableCommit {
            before: self.expected.clone(),
            after: live.witness(),
            changed,
        })
    }
}
impl State {
    /// Prepare a Client-only Secret write while an application retains its exact
    /// first-winner interaction claim. Generic turn/hook variables cannot create Secrets.
    pub async fn prepare_secret_write(
        &self,
        values: BTreeMap<String, String>,
    ) -> Result<PreparedSecretWrite, Error> {
        if self.actor != microcrab_protocol::VariableRole::Client {
            return Err(Error::config("only Client may submit Secret values"));
        }
        let Writer::Session(owner) = &self.writer else {
            return Err(Error::Closed);
        };
        let endpoint = owner.upgrade().ok_or(Error::Closed)?;
        let fence = endpoint.fence().await?;
        endpoint.ensure_open()?;
        let (expected, references_revision, mut candidate, references) = {
            let live = self.inner.lock().unwrap_or_else(|error| error.into_inner());
            (
                live.witness(),
                live.references.revision,
                live.snapshot.variables.clone(),
                live.snapshot.references.clone(),
            )
        };
        // Reference keys are authoritative even when they satisfy the Secret grammar.
        if values.keys().any(|name| references.owns(name)) {
            return Err(Error::config("Secret key is owned by a reference"));
        }
        candidate.write_secrets(&values)?;
        Ok(PreparedSecretWrite {
            state: self.clone(),
            endpoint,
            expected,
            references_revision,
            candidate,
            vault_values: values,
            _fence: fence,
        })
    }

    /// Capture the entire Secret set under one live-State lock. Raw access is crate-private.
    pub(crate) fn injection_view(&self) -> super::super::variables::InjectionView {
        self.inner
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .snapshot
            .variables
            .injection_view()
    }
    pub(crate) fn secret_snapshot(&self) -> super::super::variables::SecretSnapshot {
        let live = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        let raw_status = live.snapshot.vault_store.status();
        let effective_status = live.snapshot.vault_store.effective_missing_secret_status();
        if raw_status != super::super::vault::VaultUnlockStatus::Unlocked {
            return super::super::variables::SecretSnapshot::from_arc_and_status(
                Arc::new(Vec::new()),
                raw_status,
            );
        }
        if !live.snapshot.vault_store.is_empty() {
            let vault_pairs = live.snapshot.vault_store.all_secret_pairs();
            let var_snap = live.snapshot.variables.secret_snapshot();
            let has_unmirrored = var_snap
                .entries()
                .any(|(key, _)| !vault_pairs.iter().any(|(vk, _)| vk == key));
            if !has_unmirrored {
                return super::super::variables::SecretSnapshot::from_arc_and_status(
                    vault_pairs,
                    effective_status,
                );
            }
            let mut merged = (*vault_pairs).clone();
            for (key, value) in var_snap.entries() {
                if !merged.iter().any(|(vk, _)| vk == key) {
                    merged.push((key.to_owned(), value.to_owned()));
                }
            }
            return super::super::variables::SecretSnapshot::from_arc_and_status(
                Arc::new(merged),
                effective_status,
            );
        }
        let var_snap = live.snapshot.variables.secret_snapshot();
        if effective_status != super::super::vault::VaultUnlockStatus::Unlocked {
            return super::super::variables::SecretSnapshot::from_arc_and_status(
                Arc::new(
                    var_snap
                        .entries()
                        .map(|(k, v)| (k.to_owned(), v.to_owned()))
                        .collect(),
                ),
                effective_status,
            );
        }
        var_snap
    }

    pub(crate) fn install_vault_context(&self, ctx: super::super::vault::VaultUnlockContext) {
        let mut live = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        live.vault_context = ctx;
    }

    /// Install a caller composite KEK (`VaultKekSource::CallerComposite`) directly superseding
    /// `ProcessIncarnation`. Unlocks any retained `AwaitingCallerKey` / `CallerKeyMismatch` box
    /// in-place and restores any `SecretOrigin::Client` handles into `Variables`.
    pub(crate) fn provide_caller_vault_key(
        &self,
        key: [u8; 32],
    ) -> Result<super::super::vault::VaultUnlockStatus, Error> {
        let mut live = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        if live.snapshot.vault_store.status()
            == super::super::vault::VaultUnlockStatus::ScopeOrIntegrityMismatch
        {
            return Ok(super::super::vault::VaultUnlockStatus::ScopeOrIntegrityMismatch);
        }
        live.vault_context.kek = super::super::vault::VaultKekSource::CallerComposite(key);
        let ctx = live.vault_context.clone();
        if live.snapshot.vault_store.has_locked_box() {
            let status = live.snapshot.vault_store.unlock(&ctx);
            if status == super::super::vault::VaultUnlockStatus::Unlocked {
                let snap = &mut live.snapshot;
                if snap.variables.restore_vault_handles(&snap.vault_store) {
                    snap.variables.activate();
                    live.variables_revision = live.variables_revision.saturating_add(1);
                }
                live.snapshot
                    .vault_store
                    .drain_transient_into_durable(&ctx)?;
            }
            return Ok(status);
        }
        live.snapshot.vault_store.rekey_if_unlocked(&ctx)?;
        Ok(live.snapshot.vault_store.status())
    }

    /// Intern an auto-masked (`SecretOrigin::Vault`) secret inside `VaultSecretStore` without
    /// mutating `Variables` or advancing `variables_revision`.
    #[cfg(test)]
    pub(crate) fn intern_vault_secret(
        &self,
        kind: &str,
        raw_bytes: &[u8],
    ) -> Result<(String, String, bool), Error> {
        let mut live = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        let ctx = live.vault_context.clone();
        live.snapshot
            .vault_store
            .intern_vault_secret(kind, raw_bytes, &ctx)
    }

    /// Atomically intern a batch of `SecretOrigin::Vault` secrets on a cloned store and
    /// commit only if `check` accepts the interned `(slot_id, surrogate, inserted_new)` tuples.
    pub(crate) fn try_intern_vault_secrets_batch<R, E>(
        &self,
        items: &[(&str, &[u8])],
        check: impl FnOnce(&[(String, String, bool)]) -> Result<R, E>,
    ) -> Result<Result<R, E>, Error> {
        let mut live = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        let ctx = live.vault_context.clone();
        let mut staged = live.snapshot.vault_store.clone();
        let interned = staged.intern_vault_secrets_batch(items, &ctx)?;
        match check(&interned) {
            Ok(val) => {
                live.snapshot.vault_store = staged;
                Ok(Ok(val))
            }
            Err(err) => Ok(Err(err)),
        }
    }

    /// Merge a client-sealed `MCV1` delta envelope into the live session Vault store.
    pub(crate) fn merge_caller_sealed_vault_delta(
        &self,
        delta_b64: &str,
    ) -> Result<Vec<super::super::vault::PublicVaultSurrogate>, Error> {
        let mut live = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        let ctx = live.vault_context.clone();
        live.snapshot
            .vault_store
            .merge_caller_sealed_delta(delta_b64, &ctx)
    }
}
