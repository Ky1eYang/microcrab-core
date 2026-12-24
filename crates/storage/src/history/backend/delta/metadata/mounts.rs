//! SessionState owns the private mount descriptors. Project only their wire
//! field, preserving descriptor order and keeping user-defined JSON opaque.
use super::{ContentDomain, Digest32, Error, Metadata};
use microcrab_session::SessionState;
use serde_json::Value;

const MOUNTS: &str = "dynamic_reference_mounts";

fn inline_slot(mount: &mut Value) -> Result<Option<&mut Value>, Error> {
    match mount.get("kind").and_then(Value::as_str) {
        Some("host") => Ok(None),
        Some("inline") => mount
            .get_mut("content")
            .map(Some)
            .ok_or_else(|| Error::audit("missing inline reference content slot")),
        _ => Err(Error::audit("unknown checkpoint reference mount kind")),
    }
}

pub(super) fn detach(
    state: &mut SessionState,
    reference: &mut impl FnMut(Vec<u8>) -> Result<Digest32, Error>,
) -> Result<Option<Digest32>, Error> {
    let mut wire = serde_json::to_value(&*state)?;
    let Some(mounts) = wire.as_object_mut().and_then(|map| map.remove(MOUNTS)) else {
        return Ok(None);
    };
    let Value::Array(mut mounts) = mounts else {
        return Err(Error::audit("invalid checkpoint reference mount list"));
    };
    for mount in &mut mounts {
        if let Some(slot) = inline_slot(mount)? {
            let Value::String(text) = slot.take() else {
                return Err(Error::audit("non-text inline reference content"));
            };
            *slot = serde_json::to_value(reference(text.into_bytes())?)?;
        }
    }
    // Keep the frame root fixed even if many descriptors share a body.
    let manifest = reference(serde_json::to_vec(&mounts)?)?;
    *state = serde_json::from_value(wire)?;
    Ok(Some(manifest))
}

impl Metadata {
    pub(super) async fn restore_mounts(
        &mut self,
        state: &mut SessionState,
        storage: &dyn crate::ir::ContentPort,
        domain: &ContentDomain,
    ) -> Result<(), Error> {
        let mut wire = serde_json::to_value(&*state)?;
        if wire.get(MOUNTS).is_some() {
            return Err(Error::audit("inline checkpoint reference mount list"));
        }
        let Some(manifest) = self.refs.mounts else {
            return Ok(());
        };
        let mut mounts: Vec<Value> =
            serde_json::from_slice(self.body(storage, domain, manifest).await?)?;
        if mounts.is_empty() {
            return Err(Error::audit("empty checkpoint reference mount list"));
        }
        for mount in &mut mounts {
            if let Some(slot) = inline_slot(mount)? {
                let digest = serde_json::from_value(slot.take())?;
                let text = std::str::from_utf8(self.body(storage, domain, digest).await?)
                    .map_err(|_| Error::audit("inline reference content is not UTF-8"))?;
                *slot = Value::String(text.to_owned());
            }
        }
        wire[MOUNTS] = Value::Array(mounts);
        *state = serde_json::from_value(wire)?;
        Ok(())
    }
}
