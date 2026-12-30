//! Atomic Agent-owned variable mutations, destination checks, and Vault mirroring.
use super::{State, Writer};
use crate::Error;
use crate::state::variables::AgentOrdinaryWriteOutcome;
use crate::state::vault::SecretOrigin;
use microcrab_protocol::{VariableRole, VariableVisibility};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

/// Outcome metadata returned after committing an Agent-captured Secret variable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AgentSecretWriteOutcome {
    pub(crate) surrogate: String,
    pub(crate) bytes: usize,
}

impl State {
    /// Pre-flight ownership and Vault writability validation before running a tool with `_into`.
    pub(crate) fn check_agent_capture_destination(
        &self,
        key: &str,
        secret: bool,
    ) -> Result<(), Error> {
        crate::admission::variables::validate_custom_key(key)?;
        let live = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        if live.snapshot.references.owns(key) {
            return Err(Error::VariableForbidden(
                format!("variable key {key} is owned by a reference").into(),
            ));
        }
        if let Some(meta) = live.snapshot.variables.metadata_for(key) {
            if meta.owner != VariableRole::Agent {
                return Err(Error::VariableForbidden(
                    format!(
                        "cannot capture into variable {key} owned by {:?}",
                        meta.owner
                    )
                    .into(),
                ));
            }
            let existing_is_secret = meta.visibility == VariableVisibility::Secret;
            if existing_is_secret != secret {
                return Err(Error::VariableForbidden(
                    format!("cannot change visibility kind of existing Agent variable {key}")
                        .into(),
                ));
            }
        }
        if secret {
            if !microcrab_protocol::valid_secret_key(key) {
                return Err(Error::config("invalid Secret variable key"));
            }
            if let Some(origin) = live.snapshot.vault_store.entry_origin(key)
                && origin != SecretOrigin::Agent
            {
                return Err(Error::VariableForbidden(
                    format!("cannot capture into Secret slot {key} owned by {origin:?}").into(),
                ));
            }
            live.snapshot.vault_store.ensure_mutable_for_write()?;
        }
        Ok(())
    }

    async fn acquire_optional_fence(
        &self,
        cancel: &CancellationToken,
    ) -> Result<Option<crate::state::endpoint::VariableFence>, Error> {
        let Writer::Session(owner) = &self.writer else {
            return Ok(None);
        };
        let endpoint = owner.upgrade().ok_or(Error::Closed)?;
        let fence = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(Error::Cancelled),
            res = endpoint.fence() => res?,
        };
        Ok(Some(fence))
    }

    /// Commit an Agent-owned ordinary (`visible`/`invisible`) variable write.
    /// Acquires the Session variable fence when attached so concurrent writes remain ordered.
    pub(crate) async fn commit_agent_ordinary_write(
        &self,
        key: &str,
        value: Value,
        visibility: VariableVisibility,
        degrade_large_json_to_text: bool,
        cancel: &CancellationToken,
    ) -> Result<AgentOrdinaryWriteOutcome, Error> {
        let _fence = self.acquire_optional_fence(cancel).await?;
        let mut live = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        if live.snapshot.references.owns(key) {
            return Err(Error::VariableForbidden(
                format!("variable key {key} is owned by a reference").into(),
            ));
        }
        let mut candidate = live.snapshot.variables.clone();
        let outcome =
            candidate.upsert_agent_ordinary(key, value, visibility, degrade_large_json_to_text)?;
        if candidate != live.snapshot.variables {
            live.variables_revision = live.variables_revision.checked_add(1).ok_or_else(|| {
                crate::budget::reject(crate::LimitKind::Arithmetic, "variable revision overflow")
            })?;
            live.snapshot.variables = candidate;
        }
        Ok(outcome)
    }

    /// Commit an Agent `_into`-captured Secret variable into both `Variables`
    /// (`owner: Agent`) and `VaultSecretStore` (`SecretOrigin::Agent`, pre-sealed `MCV1`).
    pub(crate) async fn commit_agent_secret_capture(
        &self,
        key: &str,
        raw_utf8: &str,
        cancel: &CancellationToken,
    ) -> Result<AgentSecretWriteOutcome, Error> {
        let _fence = self.acquire_optional_fence(cancel).await?;
        let mut live = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        if live.snapshot.references.owns(key) {
            return Err(Error::VariableForbidden(
                format!("variable key {key} is owned by a reference").into(),
            ));
        }
        let mut variables_candidate = live.snapshot.variables.clone();
        variables_candidate.upsert_agent_captured_secret(key, raw_utf8)?;
        let vault_ctx = live.vault_context.clone();
        let mut vault_candidate = live.snapshot.vault_store.clone();
        let surrogate = vault_candidate.upsert_named_secret(
            key,
            raw_utf8.as_bytes(),
            SecretOrigin::Agent,
            &vault_ctx,
        )?;
        let vars_changed = variables_candidate != live.snapshot.variables;
        if vars_changed {
            live.variables_revision = live.variables_revision.checked_add(1).ok_or_else(|| {
                crate::budget::reject(crate::LimitKind::Arithmetic, "variable revision overflow")
            })?;
            live.snapshot.variables = variables_candidate;
        }
        live.snapshot.vault_store = vault_candidate;
        Ok(AgentSecretWriteOutcome {
            surrogate,
            bytes: raw_utf8.len(),
        })
    }

    /// Remove an Agent-owned variable (ordinary or Agent-captured secret) and keep
    /// `VaultSecretStore` synchronized.
    pub(crate) async fn commit_agent_remove(
        &self,
        key: &str,
        cancel: &CancellationToken,
    ) -> Result<bool, Error> {
        let _fence = self.acquire_optional_fence(cancel).await?;
        let mut live = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        if live.snapshot.references.owns(key) {
            return Err(Error::VariableForbidden(
                format!("variable key {key} is owned by a reference").into(),
            ));
        }
        let mut variables_candidate = live.snapshot.variables.clone();
        let removed_var = variables_candidate.remove_agent_owned(key)?;
        let vault_ctx = live.vault_context.clone();
        let mut vault_candidate = live.snapshot.vault_store.clone();
        let removed_vault =
            vault_candidate.remove_secret_for_actor(key, VariableRole::Agent, &vault_ctx)?;
        if removed_var {
            live.variables_revision = live.variables_revision.checked_add(1).ok_or_else(|| {
                crate::budget::reject(crate::LimitKind::Arithmetic, "variable revision overflow")
            })?;
            live.snapshot.variables = variables_candidate;
        }
        if removed_vault {
            live.snapshot.vault_store = vault_candidate;
        }
        Ok(removed_var || removed_vault)
    }
}
