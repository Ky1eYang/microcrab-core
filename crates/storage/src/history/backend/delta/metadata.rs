//! Separate stable, typed parts of a checkpoint from its changing counters.
//! Only the selected frame needs its metadata bodies on cold restore.
use super::{
    ContentDomain, CreatorEnvelope, Digest32, Error, Segments, map_store_error,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

mod mounts;

#[derive(Default, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct References {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) system: Option<Digest32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) tools: Option<Digest32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) prompt_config: Option<Digest32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) permission: Option<Digest32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) compaction_summary: Option<Digest32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) mounts: Option<Digest32>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Metadata {
    // Keep exact JSON order for the byte comparison on an internal flush.
    pub(super) shell: String,
    pub(super) refs: References,
    // Verified metadata bodies for the current head only. Never persisted.
    #[serde(skip)]
    retained: BTreeMap<Digest32, Vec<u8>>,
}

impl Metadata {
    pub(super) fn detach(
        checkpoint: &mut CreatorEnvelope,
        previous: Option<&Self>,
        segments: &mut Segments,
    ) -> Result<Self, Error> {
        let mut retained = BTreeMap::new();
        let mut reference = |bytes: Vec<u8>| -> Result<Digest32, Error> {
            let digest = Digest32::of_bytes(&bytes);
            match previous
                .and_then(|p| p.retained.get(&digest))
                .or_else(|| retained.get(&digest))
            {
                Some(prior) if prior != &bytes => {
                    return Err(Error::audit("checkpoint body identity conflict"));
                }
                Some(_) => {}
                None => {
                    segments.insert(bytes.clone())?;
                }
            }
            retained.insert(digest, bytes);
            Ok(digest)
        };
        let mut refs = References::default();
        let ctx = &mut checkpoint.recover.context;
        if !ctx.system.is_empty() {
            refs.system = Some(reference(std::mem::take(&mut ctx.system).into_bytes())?);
        }
        if !ctx.tools.is_empty() {
            refs.tools = Some(reference(serde_json::to_vec(&std::mem::take(
                &mut ctx.tools,
            ))?)?);
        }
        if let Some(marker) = &mut ctx.compaction {
            // Match the raw text segment in the model-facing baseline item.
            refs.compaction_summary =
                Some(reference(std::mem::take(&mut marker.summary).into_bytes())?);
        }
        if let Some(permission) = ctx
            .committed_state
            .as_mut()
            .and_then(|v| v.get_mut("permission"))
            && !permission.is_null()
        {
            refs.permission = Some(reference(serde_json::to_vec(&permission.take())?)?);
        }
        // Same representation and Session domain as the Directory manifest.
        if let Some(prompt) = checkpoint.recover.prompt_config.take() {
            refs.prompt_config = Some(reference(serde_json::to_vec(&prompt)?)?);
        }
        refs.mounts = mounts::detach(&mut checkpoint.recover.state, &mut reference)?;
        Ok(Self {
            shell: serde_json::to_string(checkpoint)?,
            refs,
            retained,
        })
    }

    pub(super) async fn body(
        &mut self,
        storage: &dyn crate::ir::ContentPort,
        domain: &ContentDomain,
        digest: Digest32,
    ) -> Result<&[u8], Error> {
        use std::collections::btree_map::Entry;
        Ok(match self.retained.entry(digest) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let bytes = storage
                    .get_bytes(domain, digest)
                    .await
                    .map_err(map_store_error)?
                    .ok_or_else(|| Error::audit("missing checkpoint metadata body"))?;
                if Digest32::of_bytes(&bytes) != digest {
                    return Err(Error::audit("corrupt checkpoint metadata body"));
                }
                entry.insert(bytes)
            }
        })
    }

    pub(super) async fn decode(
        &mut self,
        storage: &dyn crate::ir::ContentPort,
        domain: &ContentDomain,
    ) -> Result<CreatorEnvelope, Error> {
        let mut value: CreatorEnvelope = serde_json::from_str(&self.shell)?;
        let ctx = &mut value.recover.context;
        if !ctx.system.is_empty() || !ctx.tools.is_empty() || value.recover.prompt_config.is_some()
        {
            return Err(Error::audit("inline checkpoint metadata body"));
        }
        if let Some(digest) = self.refs.system {
            ctx.system = std::str::from_utf8(self.body(storage, domain, digest).await?)
                .map_err(|_| Error::audit("checkpoint system text is not UTF-8"))?
                .to_owned();
            if ctx.system.is_empty() {
                return Err(Error::audit("empty checkpoint system reference"));
            }
        }
        if let Some(digest) = self.refs.tools {
            ctx.tools = serde_json::from_slice(self.body(storage, domain, digest).await?)?;
            if ctx.tools.is_empty() {
                return Err(Error::audit("empty checkpoint tool reference"));
            }
        }
        match (&mut ctx.compaction, self.refs.compaction_summary) {
            (Some(marker), Some(digest)) if marker.summary.is_empty() => {
                marker.summary = std::str::from_utf8(self.body(storage, domain, digest).await?)
                    .map_err(|_| Error::audit("checkpoint summary is not UTF-8"))?
                    .to_owned();
                if marker.summary.trim().is_empty() {
                    return Err(Error::audit("empty checkpoint summary reference"));
                }
            }
            (None, None) => {}
            _ => return Err(Error::audit("checkpoint compaction summary slot mismatch")),
        }
        if let Some(digest) = self.refs.prompt_config {
            value.recover.prompt_config = Some(serde_json::from_slice(
                self.body(storage, domain, digest).await?,
            )?);
        }
        let permission = ctx
            .committed_state
            .as_mut()
            .and_then(|v| v.get_mut("permission"));
        if permission.as_ref().is_some_and(|v| !v.is_null()) {
            return Err(Error::audit("inline checkpoint permission inventory"));
        }
        if let Some(digest) = self.refs.permission {
            let slot =
                permission.ok_or_else(|| Error::audit("missing checkpoint permission slot"))?;
            *slot = serde_json::from_slice(self.body(storage, domain, digest).await?)?;
            if slot.is_null() {
                return Err(Error::audit("null checkpoint permission reference"));
            }
        }
        self.restore_mounts(&mut value.recover.state, storage, domain)
            .await?;
        Ok(value)
    }
}
