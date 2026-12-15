//! State-owned reference loading, mounting, mutation, and library redirect commits.
use super::super::reference::{
    self, ListedReference, ReferenceContent, ReferenceEntry, ReferencePatch, ReferenceQuota,
    ReferenceRedirectDestination, ReferenceWrite, References,
};
use super::{LiveState, State};
use crate::utils::lock::lock_unpoisoned;
use crate::{Error, VariablesChange};
use std::collections::BTreeMap;
use std::sync::Arc;

impl State {
    pub(crate) fn writable_reference(
        &self,
        kind: Option<&str>,
    ) -> Result<reference::DynReference, Error> {
        let live = lock_unpoisoned(&self.inner);
        let target_kind = match kind {
            Some(kind) => kind,
            None => live.references.default_writable.as_deref().ok_or_else(|| {
                Error::denied("no default writable reference implementation is configured")
            })?,
        };
        let reference = live
            .snapshot
            .references
            .get(target_kind)
            .cloned()
            .ok_or_else(|| {
                Error::config_with_private(
                    "requested reference kind is not installed",
                    format!("reference kind `{target_kind}` is not installed"),
                )
            })?;
        if !reference.capabilities().add {
            return Err(Error::denied_with_private(
                "target reference kind is read-only",
                format!("reference kind `{target_kind}` does not allow writes"),
            ));
        }
        Ok(reference)
    }

    pub(crate) fn default_writable_kind(&self) -> Option<String> {
        lock_unpoisoned(&self.inner).references.default_writable.clone()
    }

    pub(crate) async fn refresh_references_async(
        &self,
        cancel: tokio_util::sync::CancellationToken,
    ) -> Result<(), Error> {
        let references = self.snapshot().references.clone();
        for reference in references.iter() {
            if cancel.is_cancelled() {
                return Err(Error::Cancelled);
            }
            if reference.capabilities().refresh {
                reference.refresh(cancel.clone()).await?;
            }
        }
        self.refresh_reference_projection()?;
        Ok(())
    }

    /// Refresh only writable reference kinds (such as external personal library / media)
    /// at turn/round admission without rescanning read-only host/git sources on ordinary turns.
    pub(crate) async fn refresh_writable_references(
        &self,
        cancel: tokio_util::sync::CancellationToken,
    ) -> Result<(), Error> {
        let references = {
            let live = lock_unpoisoned(&self.inner);
            if !live.references.loaded {
                return Ok(());
            }
            live.snapshot.references.clone()
        };
        let mut refreshed = Vec::new();
        for reference in references.iter() {
            if cancel.is_cancelled() {
                return Err(Error::Cancelled);
            }
            let caps = reference.capabilities();
            if caps.refresh && (caps.add || caps.update || caps.remove) {
                if let Some(composite) = reference.as_composite() {
                    composite.refresh_writable(cancel.clone()).await?;
                } else {
                    reference.refresh(cancel.clone()).await?;
                }
                refreshed.push(reference);
            }
        }
        if refreshed.is_empty() {
            return Ok(());
        }
        let mut updates = Vec::with_capacity(refreshed.len());
        for reference in refreshed {
            let projection = reference.projections()?;
            updates.push((reference.kind().to_owned(), projection));
        }
        let mut live = lock_unpoisoned(&self.inner);
        for (kind, projection) in updates {
            if projection.exact.is_none() && projection.short_model.is_none() {
                live.references
                    .projection
                    .retain(|(existing, _)| existing != &kind);
            } else if let Some((_, slot)) = live
                .references
                .projection
                .iter_mut()
                .find(|(existing, _)| existing == &kind)
            {
                *slot = projection;
            } else {
                live.references.projection.push((kind, projection));
            }
        }
        Ok(())
    }

    pub(crate) async fn add_reference(
        &self,
        kind: Option<&str>,
        write: ReferenceWrite,
        cancel: tokio_util::sync::CancellationToken,
    ) -> Result<ReferenceEntry, Error> {
        let target = self.writable_reference(kind)?;
        let entry = target.add(write, cancel).await?;
        let _ = self.refresh_reference_projection();
        Ok(entry)
    }

    pub(crate) async fn update_reference(
        &self,
        id: &str,
        patch: ReferencePatch,
        cancel: tokio_util::sync::CancellationToken,
    ) -> Result<ReferenceEntry, Error> {
        let references = self.snapshot().references.clone();
        let owner = reference::owner_of_id(&references, id, cancel.clone())
            .await?
            .ok_or_else(|| {
                Error::reference_with_private(
                    "requested reference was not found",
                    format!("reference `{id}` was not found"),
                )
            })?;
        let entry = owner.update(id, patch, cancel).await?;
        let _ = self.refresh_reference_projection();
        Ok(entry)
    }

    pub(crate) async fn remove_reference(
        &self,
        id: &str,
        cancel: tokio_util::sync::CancellationToken,
    ) -> Result<bool, Error> {
        let references = self.snapshot().references.clone();
        let owner = reference::owner_of_id(&references, id, cancel.clone())
            .await?
            .ok_or_else(|| {
                Error::reference_with_private(
                    "requested reference was not found",
                    format!("reference `{id}` was not found"),
                )
            })?;
        let removed = owner.remove(id, cancel).await?;
        let _ = self.refresh_reference_projection();
        Ok(removed)
    }

    pub(crate) async fn reference_quota(
        &self,
        kind: Option<&str>,
        cancel: tokio_util::sync::CancellationToken,
    ) -> Result<Option<ReferenceQuota>, Error> {
        if let Some(target_kind) = kind
            && let Some(reference) = self.snapshot().references.get(target_kind).cloned()
            && reference.capabilities().quota
        {
            return Ok(reference.quota(cancel).await?);
        }
        if let Some(default_kind) = self.default_writable_kind()
            && let Some(reference) = self.snapshot().references.get(&default_kind).cloned()
            && reference.capabilities().quota
        {
            return Ok(reference.quota(cancel).await?);
        }
        for reference in self.snapshot().references.iter() {
            if reference.capabilities().quota
                && let Some(quota) = reference.quota(cancel.clone()).await?
            {
                return Ok(Some(quota));
            }
        }
        Ok(None)
    }

    pub async fn expand_reference(
        &self,
        id: &str,
        cancel: tokio_util::sync::CancellationToken,
    ) -> Result<ReferenceContent, Error> {
        self.read_reference_async(id, cancel).await
    }

    pub(crate) async fn read_reference_async(
        &self,
        id: &str,
        cancel: tokio_util::sync::CancellationToken,
    ) -> Result<ReferenceContent, Error> {
        let references = self.snapshot().references.clone();
        reference::expand_id(&references, id, cancel).await
    }

    pub(crate) fn prepare_library_redirect(
        &self,
        expected_mime: &str,
        title: Option<&str>,
    ) -> Result<ReferenceRedirectDestination, Error> {
        let expected_mime = reference::canonical_mime(expected_mime)?;
        let title = match title {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty()
                    || trimmed.chars().count() > 256
                    || trimmed.contains('\0')
                {
                    return Err(Error::config(
                        "job redirect title must be 1..=256 non-NUL characters",
                    ));
                }
                trimmed.to_owned()
            }
            None => "job stdout".to_owned(),
        };
        Ok(ReferenceRedirectDestination {
            expected_mime,
            title,
        })
    }

    pub(crate) async fn commit_library_redirect(
        &self,
        destination: ReferenceRedirectDestination,
        lease: crate::runtime::execution::PrivateOutputLease,
        operation: crate::runtime::execution::ExecutionId,
        cancel: &tokio_util::sync::CancellationToken,
    ) -> Result<ReferenceEntry, Error> {
        if lease.media_type() != destination.expected_mime {
            return Err(Error::config("redirected output media type mismatch"));
        }
        let data = lease.as_bytes().to_vec();
        let (media_type, width, height) =
            reference::inspect_binary_for_storage(&destination.expected_mime, &data)?;
        let payload = if media_type.starts_with("text/") || media_type == "application/json" {
            let text = String::from_utf8(data).map_err(|_| {
                Error::config("redirected stdout is not valid UTF-8 for declared text media type")
            })?;
            reference::ReferencePayload::Text(text)
        } else {
            reference::ReferencePayload::Binary {
                data,
                width,
                height,
            }
        };
        self.add_reference(
            None,
            ReferenceWrite {
                id: None,
                title: Some(destination.title),
                media_type,
                payload,
                locator_hint: Some(format!("job_redirect:{}", operation.0)),
            },
            cancel.clone(),
        )
        .await
    }

    #[cfg(test)]
    pub(crate) fn install_references(&self, references: References) -> Result<(), Error> {
        self.install_references_with_default(references, None)
    }

    pub(crate) fn install_references_with_default(
        &self,
        references: References,
        default_writable_reference: Option<String>,
    ) -> Result<(), Error> {
        if let Some(kind) = &default_writable_reference {
            let target = references.get(kind).ok_or_else(|| {
                Error::config_with_private(
                    "default writable reference kind is not installed",
                    format!("default writable reference kind `{kind}` is not installed"),
                )
            })?;
            if !target.capabilities().add {
                return Err(Error::config_with_private(
                    "default writable reference kind does not support writes",
                    format!("default writable reference kind `{kind}` does not allow add"),
                ));
            }
        }
        let mut state = lock_unpoisoned(&self.inner);
        if state.references.installed {
            return Err(Error::config("references are already installed"));
        }
        let revision = state.references.revision.checked_add(1).ok_or_else(|| {
            crate::budget::reject(
                crate::LimitKind::Arithmetic,
                "reference generation overflow",
            )
        })?;
        state.snapshot.references = references;
        state.references.default_writable = default_writable_reference;
        state.references.revision = revision;
        state.references.installed = true;
        state.references.dynamic_mounts_applied = false;
        Ok(())
    }

    /// Initial delegation/recovery installs only the immutable selected material.
    pub(crate) fn install_focused_references(
        &self,
        snapshots: Vec<reference::focus::FocusSnapshot>,
    ) -> Result<(), Error> {
        reference::focus::validate_snapshots(&snapshots)?;
        let references = References::new(vec![reference::DynReference::new(
            reference::focus::FocusedReferences(snapshots.clone()),
        )?])?;
        let mut state = lock_unpoisoned(&self.inner);
        references.validate_variables(&state.snapshot.variables)?;
        state.snapshot.references = references;
        state.references.default_writable = None;
        state.references.focused_snapshots = snapshots;
        state.references.shared_entries.clear();
        state.references.projection.clear();
        state.references.loaded = false;
        state.references.revision = state.references.revision.checked_add(1).ok_or_else(|| {
            crate::budget::reject(
                crate::LimitKind::Arithmetic,
                "reference generation overflow",
            )
        })?;
        state.capabilities.catalog.clear();
        Ok(())
    }

    pub(crate) fn merge_focused_references(
        &self,
        snapshots: Vec<reference::focus::FocusSnapshot>,
        shared: Vec<(String, reference::DynReference)>,
    ) -> Result<(), Error> {
        if snapshots.is_empty() && shared.is_empty() {
            return Ok(());
        }
        let mut state = lock_unpoisoned(&self.inner);
        let mut existing_ids = std::collections::BTreeSet::new();
        for kind in state.snapshot.references.iter() {
            if matches!(kind.kind(), "focused_references" | "shared_references") {
                continue;
            }
            for entry in kind.list()? {
                existing_ids.insert(entry.id);
            }
        }
        if !snapshots.is_empty() {
            let mut merged = state.references.focused_snapshots.clone();
            for incoming in snapshots {
                incoming.validate()?;
                if existing_ids.contains(&incoming.info.id) {
                    continue;
                }
                if let Some(prior) = merged.iter().find(|row| row.info.id == incoming.info.id) {
                    if prior.digest != incoming.digest {
                        return Err(Error::config(
                            "conflicting delegated focus snapshot for existing reference id",
                        ));
                    }
                } else {
                    merged.push(incoming);
                }
            }
            reference::focus::validate_snapshots(&merged)?;
            let focused =
                reference::DynReference::new(reference::focus::FocusedReferences(merged.clone()))?;
            if state.snapshot.variables.get_all(focused.kind()).is_some() {
                return Err(Error::config_with_private(
                    "custom variable key collides with an installed reference kind",
                    format!(
                        "custom variable key `{}` collides with an installed reference kind",
                        focused.kind()
                    ),
                ));
            }
            state.snapshot.references.upsert(focused);
            state.references.focused_snapshots = merged.clone();
            if let Some(communication) = &mut state.snapshot.communication {
                communication.focus = merged;
            }
        }
        if !shared.is_empty() {
            let mut merged_shared = state.references.shared_entries.clone();
            for (id, owner) in shared {
                if existing_ids.contains(&id)
                    || state
                        .references
                        .focused_snapshots
                        .iter()
                        .any(|row| row.info.id == id)
                {
                    continue;
                }
                if let Some((_, slot)) = merged_shared.iter_mut().find(|(prior, _)| prior == &id) {
                    *slot = owner;
                } else {
                    merged_shared.push((id, owner));
                }
            }
            crate::budget::check(
                crate::LimitKind::ReferenceCount,
                merged_shared.len(),
                reference::focus::MAX_FOCUS_REFERENCES,
            )?;
            let shared_ref = reference::DynReference::new(
                reference::focus::SharedReadOnlyReference::new(merged_shared.clone()),
            )?;
            if state
                .snapshot
                .variables
                .get_all(shared_ref.kind())
                .is_some()
            {
                return Err(Error::config_with_private(
                    "custom variable key collides with an installed reference kind",
                    format!(
                        "custom variable key `{}` collides with an installed reference kind",
                        shared_ref.kind()
                    ),
                ));
            }
            state.snapshot.references.upsert(shared_ref);
            state.references.shared_entries = merged_shared;
        }
        state.references.projection = capture_reference_projections(&state.snapshot.references)?;
        state.references.revision = state.references.revision.checked_add(1).ok_or_else(|| {
            crate::budget::reject(
                crate::LimitKind::Arithmetic,
                "reference generation overflow",
            )
        })?;
        Ok(())
    }

    /// Load every installed kind. The state lock is not held across the await.
    pub(crate) async fn load_references(
        &self,
        cancel: tokio_util::sync::CancellationToken,
    ) -> Result<(), Error> {
        self.restore_dynamic_references()?;
        let references = self.snapshot().references.clone();
        for reference in references.iter() {
            if cancel.is_cancelled() {
                return Err(Error::Cancelled);
            }
            reference.load(cancel.clone()).await?;
        }
        lock_unpoisoned(&self.inner).references.loaded = true;
        Ok(())
    }

    /// Mount dynamic Host or Session-inline references (e.g. from WASM `init` or Rhai scripting),
    /// persist their recovery specs in `SessionState`, load them, and refresh State projections.
    pub(crate) async fn mount_dynamic_references(
        &self,
        mounts: Vec<reference::DynamicReferenceMount>,
        cancel: tokio_util::sync::CancellationToken,
    ) -> Result<(), Error> {
        if mounts.is_empty() {
            return Ok(());
        }
        let grouped = {
            let mut state = lock_unpoisoned(&self.inner);
            let host = state.host.clone();
            let grouped = build_dynamic_reference_members(host.as_ref(), &mounts)?;
            for (target_kind, members) in &grouped {
                if state.snapshot.variables.get_all(target_kind).is_some() {
                    return Err(Error::config_with_private(
                        "reference kind collides with custom variable",
                        format!("reference kind `{target_kind}` collides with custom variable"),
                    ));
                }
                attach_reference_members_locked(&mut state, target_kind, members.clone())?;
            }
            for mount in mounts {
                if !state.snapshot.dynamic_reference_mounts.contains(&mount) {
                    state.snapshot.dynamic_reference_mounts.push(mount);
                }
            }
            state.references.installed = true;
            state.references.dynamic_mounts_applied = true;
            state.references.revision = state.references.revision.checked_add(1).ok_or_else(|| {
                crate::budget::reject(
                    crate::LimitKind::Arithmetic,
                    "reference generation overflow",
                )
            })?;
            grouped
        };
        for (_, members) in grouped {
            for member in members {
                if cancel.is_cancelled() {
                    return Err(Error::Cancelled);
                }
                member.load(cancel.clone()).await?;
            }
        }
        let _ = self.refresh_reference_projection();
        Ok(())
    }

    fn restore_dynamic_references(&self) -> Result<(), Error> {
        let mut state = lock_unpoisoned(&self.inner);
        if state.references.dynamic_mounts_applied
            || state.snapshot.dynamic_reference_mounts.is_empty()
        {
            state.references.dynamic_mounts_applied = true;
            return Ok(());
        }
        let mounts = state.snapshot.dynamic_reference_mounts.clone();
        let host = state.host.clone();
        let grouped = build_dynamic_reference_members(host.as_ref(), &mounts)?;
        for (target_kind, members) in grouped {
            if state.snapshot.variables.get_all(&target_kind).is_some() {
                return Err(Error::config_with_private(
                    "custom variable key collides with mounted reference kind",
                    format!(
                        "custom variable key `{target_kind}` collides with mounted reference kind"
                    ),
                ));
            }
            attach_reference_members_locked(&mut state, &target_kind, members)?;
        }
        state.references.dynamic_mounts_applied = true;
        Ok(())
    }

    pub fn list_references(&self) -> Result<Vec<ListedReference>, Error> {
        reference::list_all(&self.snapshot().references)
    }

    /// Replace one preloaded kind at an idle Session configuration boundary.
    /// The caller owns foreground and the variable fence. User reference code
    /// runs before the State lock; validation failure preserves both wiring and
    /// the committed projection, and never changes historical Context frames.
    #[cfg(test)]
    pub(crate) fn replace_reference(
        &self,
        reference: reference::DynReference,
    ) -> Result<(), Error> {
        microcrab_protocol::validate_reference_kind(reference.kind())?;
        let projection = reference.projections()?;
        let original = lock_unpoisoned(&self.inner).clone();
        let mut candidate = original.clone();
        let mut references: Vec<_> = original.snapshot.references.iter().cloned().collect();
        if let Some(existing) = references
            .iter_mut()
            .find(|existing| existing.kind() == reference.kind())
        {
            *existing = reference.clone();
        } else {
            references.push(reference.clone());
        }
        candidate.snapshot.references = References::new(references)?;
        candidate
            .snapshot
            .references
            .validate_variables(&candidate.snapshot.variables)?;
        let previous = candidate
            .references
            .projection
            .iter()
            .position(|(kind, _)| kind == reference.kind());
        match (
            previous,
            projection.exact.is_some() || projection.short_model.is_some(),
        ) {
            (Some(index), true) => candidate.references.projection[index].1 = projection,
            (Some(index), false) => {
                candidate.references.projection.remove(index);
            }
            (None, true) => candidate
                .references
                .projection
                .push((reference.kind().to_owned(), projection)),
            (None, false) => {}
        }
        super::projection::current_projection(&candidate, true)
            .map_err(super::projection::projection_error)?;
        let mut live = lock_unpoisoned(&self.inner);
        if live.runtime_instance_id != original.runtime_instance_id
            || live.variables_revision != original.variables_revision
            || live.references.revision != original.references.revision
            || live.short_model_refs != original.short_model_refs
            || live.references.projection != original.references.projection
            || live.active_correspondents != original.active_correspondents
            || live.snapshot.communication != original.snapshot.communication
            || live.snapshot.selected_mode != original.snapshot.selected_mode
        {
            return Err(Error::config(
                "State changed while replacing references; retry at an idle boundary",
            ));
        }
        let revision = live.references.revision.checked_add(1).ok_or_else(|| {
            crate::budget::reject(
                crate::LimitKind::Arithmetic,
                "reference generation overflow",
            )
        })?;
        live.snapshot.references = candidate.snapshot.references;
        live.references.revision = revision;
        live.references.projection = candidate.references.projection;
        Ok(())
    }

    pub(crate) fn refresh_reference_projection(&self) -> Result<(), Error> {
        let references = self.snapshot().references.clone();
        let projection = capture_reference_projections(&references)?;
        lock_unpoisoned(&self.inner).references.projection = projection;
        Ok(())
    }
}

pub(super) fn capture_reference_projections(
    references: &References,
) -> Result<Vec<(String, reference::ReferenceProjection)>, Error> {
    references
        .iter()
        .filter_map(|reference| match reference.projections() {
            Ok(projection) if projection.exact.is_none() && projection.short_model.is_none() => {
                None
            }
            Ok(projection) => Some(Ok((reference.kind().to_owned(), projection))),
            Err(error) => Some(Err(Error::from(error))),
        })
        .collect()
}

pub(super) fn reject_owned_keys(
    references: &References,
    change: &VariablesChange,
) -> Result<(), Error> {
    for key in change
        .set
        .keys()
        .chain(change.remove.iter())
        .chain(change.scoped_set.iter().map(|entry| &entry.name))
    {
        if references.owns(key) {
            return Err(Error::config_with_private(
                "reference kind is not a custom variable",
                format!("reference kind `{key}` is not a custom variable"),
            ));
        }
    }
    Ok(())
}

fn attach_reference_members_locked(
    state: &mut LiveState,
    target_kind: &str,
    members: Vec<reference::DynReference>,
) -> Result<(), Error> {
    if members.is_empty() {
        return Ok(());
    }
    match state.snapshot.references.get(target_kind) {
        None => {
            let composite =
                reference::DynReference::new(reference::CompositeReference::new(target_kind, members))?;
            state.snapshot.references.upsert(composite);
        }
        Some(existing) => {
            if let Some(composite) = existing.as_composite() {
                composite.append_members(members);
            } else {
                let mut combined = vec![existing.clone()];
                combined.extend(members);
                let composite = reference::DynReference::new(
                    reference::CompositeReference::new(target_kind, combined),
                )?;
                state.snapshot.references.upsert(composite);
            }
        }
    }
    Ok(())
}

fn build_dynamic_reference_members(
    host: Option<&Arc<dyn microcrab_host_api::Host>>,
    mounts: &[reference::DynamicReferenceMount],
) -> Result<Vec<(String, Vec<reference::DynReference>)>, Error> {
    use reference::{DynReference, DynamicReferenceMount, HostMarkdownReference, HostReferenceSpec};
    use sha2::{Digest, Sha256};
    let mut host_groups: BTreeMap<String, Vec<HostReferenceSpec>> = BTreeMap::new();
    let mut inline_groups: BTreeMap<String, Vec<(HostReferenceSpec, String)>> = BTreeMap::new();
    for mount in mounts {
        match mount {
            DynamicReferenceMount::Host {
                target_kind,
                path,
                title,
                plain_text,
            } => {
                host_groups
                    .entry(target_kind.clone())
                    .or_default()
                    .push(HostReferenceSpec {
                        path: path.clone(),
                        title: title.clone(),
                        plain_text: *plain_text,
                    });
            }
            DynamicReferenceMount::Inline {
                target_kind,
                title,
                media_type,
                content,
                plain_text,
            } => {
                let mut hasher = Sha256::new();
                hasher.update(title.as_bytes());
                hasher.update(b"\0");
                hasher.update(media_type.as_bytes());
                hasher.update(b"\0");
                hasher.update(content.as_bytes());
                let digest = format!("{:x}", hasher.finalize());
                let synthetic_path = format!("inline/{}", &digest[..16]);
                inline_groups
                    .entry(target_kind.clone())
                    .or_default()
                    .push((
                        HostReferenceSpec {
                            path: synthetic_path,
                            title: Some(title.clone()),
                            plain_text: *plain_text,
                        },
                        content.clone(),
                    ));
            }
        }
    }
    let mut by_kind: BTreeMap<String, Vec<DynReference>> = BTreeMap::new();
    for (target_kind, specs) in host_groups {
        let host = host.ok_or_else(|| {
            Error::tool("Host is unavailable for mounting workspace references")
        })?;
        let member = DynReference::new(HostMarkdownReference::from_host_specs(
            "host_markdown",
            host.clone(),
            specs,
        ))?;
        by_kind.entry(target_kind).or_default().push(member);
    }
    for (target_kind, specs) in inline_groups {
        let member = DynReference::new(HostMarkdownReference::from_memory_specs(
            "session_inline",
            specs,
        ))?;
        by_kind.entry(target_kind).or_default().push(member);
    }
    Ok(by_kind.into_iter().collect())
}
