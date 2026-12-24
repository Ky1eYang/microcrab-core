//! Reusable payloads within one Session. References are kept outside the
//! caller's JSON so user fields can never authorize a content lookup.
use crate::ir::map_store_error;
use microcrab_session::Error;
use crate::ir::{ContentDomain, ContentPort, Digest32};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, btree_map::Entry};

const NESTED_MIN_BYTES: usize = 256;

/// A batch belongs to one transaction and one content domain. Check exact
/// equality here as well as against previously persisted content on insert.
#[derive(Default)]
pub struct Segments(BTreeMap<Digest32, Vec<u8>>);

impl Segments {
    pub fn insert(&mut self, bytes: Vec<u8>) -> Result<Digest32, Error> {
        let digest = Digest32::of_bytes(&bytes);
        match self.0.entry(digest) {
            Entry::Vacant(slot) => {
                slot.insert(bytes);
            }
            Entry::Occupied(slot) if slot.get() != &bytes => {
                return Err(Error::audit("inconsistent bytes for one content identity"));
            }
            Entry::Occupied(_) => {}
        }
        Ok(digest)
    }

    pub fn into_bytes(self) -> Vec<Vec<u8>> {
        self.0.into_values().collect()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Encoding {
    Text,
    Bytes,
    Json,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BodyRef {
    path: String,
    digest: Digest32,
    encoding: Encoding,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    shell: Value,
    refs: Vec<BodyRef>,
    original: Digest32,
    newline: bool,
}

fn extract(
    value: &mut Value,
    field: &str,
    path: &mut String,
    refs: &mut Vec<BodyRef>,
    segments: &mut Segments,
) -> Result<(), Error> {
    let before = refs.len();
    let mut payload = None;
    match &mut *value {
        // The model-facing State item and the checkpoint's committed state
        // carry the same permission inventory. Use the same canonical bytes.
        v if path == "/State/state/permission" && !v.is_null() => {
            payload = Some((Encoding::Json, serde_json::to_vec(v)?));
        }
        Value::String(s)
            if !s.is_empty()
                && (s.len() >= NESTED_MIN_BYTES
                    || matches!(field, "text" | "content" | "body")) =>
        {
            payload = Some((Encoding::Text, std::mem::take(s).into_bytes()));
        }
        Value::Object(map) => {
            for (key, child) in map {
                let offset = path.len();
                path.push('/');
                path.push_str(&key.replace('~', "~0").replace('/', "~1"));
                extract(child, key, path, refs, segments)?;
                path.truncate(offset);
            }
        }
        Value::Array(values) => {
            if !values.is_empty()
                && (field == "data" || values.len() >= NESTED_MIN_BYTES)
                && let Some(bytes) = values
                    .iter()
                    .map(|v| u8::try_from(v.as_u64()?).ok())
                    .collect::<Option<Vec<_>>>()
            {
                payload = Some((Encoding::Bytes, bytes));
            } else {
                for (i, child) in values.iter_mut().enumerate() {
                    let offset = path.len();
                    path.push('/');
                    path.push_str(&i.to_string());
                    extract(child, "", path, refs, segments)?;
                    path.truncate(offset);
                }
            }
        }
        _ => {}
    }
    // A structured tool argument is a reusable body too. Never wrap already
    // extracted child references in a second, overlapping reference.
    if field == "arguments" && refs.len() == before && payload.is_none() && !value.is_null() {
        payload = Some((Encoding::Json, serde_json::to_vec(value)?));
    }
    if let Some((encoding, bytes)) = payload {
        refs.push(BodyRef {
            path: path.clone(),
            digest: segments.insert(bytes)?,
            encoding,
        });
        *value = Value::Null;
    }
    Ok(())
}

/// Only split records whose exact bytes are round-trippable. Opaque bytes,
/// duplicate JSON keys, other whitespace and noncanonical numbers stay raw.
pub fn split(raw: &[u8], segments: &mut Segments) -> Result<Option<Vec<u8>>, Error> {
    let json = raw.strip_suffix(b"\n").unwrap_or(raw);
    let Ok(mut shell) = serde_json::from_slice::<Value>(json) else {
        return Ok(None);
    };
    if serde_json::to_vec(&shell)? != json {
        return Ok(None);
    }
    let mut refs = Vec::new();
    extract(&mut shell, "", &mut String::new(), &mut refs, segments)?;
    if refs.is_empty() {
        return Ok(None);
    }
    Ok(Some(serde_json::to_vec(&Envelope {
        shell,
        refs,
        original: Digest32::of_bytes(raw),
        newline: json.len() != raw.len(),
    })?))
}

impl Envelope {
    fn fill(shell: &mut Value, reference: BodyRef, bytes: Vec<u8>) -> Result<(), Error> {
        if Digest32::of_bytes(&bytes) != reference.digest {
            return Err(Error::audit("nested body digest mismatch"));
        }
        let slot = shell
            .pointer_mut(&reference.path)
            .filter(|v| v.is_null())
            .ok_or_else(|| Error::audit("missing or duplicate nested body slot"))?;
        *slot = match reference.encoding {
            Encoding::Text => Value::String(
                String::from_utf8(bytes)
                    .map_err(|_| Error::audit("nested text body is not UTF-8"))?,
            ),
            Encoding::Bytes => Value::Array(bytes.into_iter().map(Value::from).collect()),
            Encoding::Json => serde_json::from_slice(&bytes)?,
        };
        if slot.is_null() {
            return Err(Error::audit("empty nested JSON body slot"));
        }
        Ok(())
    }

    fn finish(self) -> Result<Vec<u8>, Error> {
        let mut bytes = serde_json::to_vec(&self.shell)?;
        if self.newline {
            bytes.push(b'\n');
        }
        if Digest32::of_bytes(&bytes) != self.original {
            return Err(Error::audit("reconstructed record digest mismatch"));
        }
        Ok(bytes)
    }
}

pub async fn hydrate(
    storage: &dyn ContentPort,
    domain: &ContentDomain,
    bytes: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut envelope: Envelope = serde_json::from_slice(bytes)?;
    if envelope.refs.is_empty() {
        return Err(Error::audit("missing nested body references"));
    }
    for reference in std::mem::take(&mut envelope.refs) {
        let body = storage
            .get_bytes(domain, reference.digest)
            .await
            .map_err(map_store_error)?
            .ok_or_else(|| Error::audit("missing nested body"))?;
        Envelope::fill(&mut envelope.shell, reference, body)?;
    }
    envelope.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn distinct_facts_share_raw_bodies_without_changing_canonical_bytes() {
        let text = "quoted\"\n雪".repeat(512);
        let bytes = (0..=255u8).collect::<Vec<_>>();
        let mut segments = Segments::default();
        for id in 0..100 {
            let mut raw = serde_json::to_vec(&json!({
                "id": id, "time": 1000 + id,
                "a/b~c": [{"text": text, "other": text}],
                "payload": {"data": bytes},
                "tool": {"arguments": {"z": 1, "a": true}},
                "refs": [{"path": "/id", "digest": "authored by the user"}]
            }))
            .unwrap();
            if id % 2 == 0 {
                raw.push(b'\n');
            }
            let encoded = split(&raw, &mut segments).unwrap().unwrap();
            assert!(encoded.len() < text.len());
            let mut envelope: Envelope = serde_json::from_slice(&encoded).unwrap();
            assert_eq!(envelope.refs.len(), 4);
            for reference in std::mem::take(&mut envelope.refs) {
                let blob = segments.0[&reference.digest].clone();
                Envelope::fill(&mut envelope.shell, reference, blob).unwrap();
            }
            assert_eq!(envelope.finish().unwrap(), raw);
        }
        assert_eq!(segments.0.len(), 3);
        assert_eq!(
            segments.0[&Digest32::of_bytes(text.as_bytes())],
            text.as_bytes()
        );
        assert_eq!(segments.0[&Digest32::of_bytes(&bytes)], bytes);
    }

    #[test]
    fn opaque_input_is_raw_and_invalid_references_fail_closed() {
        let mut segments = Segments::default();
        for raw in [
            b"opaque bytes".as_slice(),
            br#"{ "text": "spaces" }"#,
            br#"{"text":"a","text":"b"}"#,
        ] {
            assert!(split(raw, &mut segments).unwrap().is_none());
        }
        assert!(segments.0.is_empty());
        let encoded = split(br#"{"text":"body"}"#, &mut segments)
            .unwrap()
            .unwrap();
        let mut envelope: Envelope = serde_json::from_slice(&encoded).unwrap();
        let reference = || BodyRef {
            path: "/text".into(),
            digest: Digest32::of_bytes(b"body"),
            encoding: Encoding::Text,
        };
        assert!(Envelope::fill(&mut envelope.shell, reference(), b"bad".to_vec()).is_err());
        Envelope::fill(&mut envelope.shell, reference(), b"body".to_vec()).unwrap();
        assert!(Envelope::fill(&mut envelope.shell, reference(), b"body".to_vec()).is_err());
        envelope.shell["text"] = json!("altered");
        assert!(envelope.finish().is_err());
    }
}
