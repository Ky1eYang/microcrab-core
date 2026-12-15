use super::{MAX_BYTES, StaticCatalog};
use wasm_encoder::{ComponentSection, CustomSection};
use wasmparser::{BinaryReader, CustomSectionReader, Parser};

const PREFIX: &str = "microcrab:agent-catalog@";
const SECTION: &str = "microcrab:agent-catalog@1";

// Read framing only. A nested component or core module cannot identify its parent.
fn outer_catalog(bytes: &[u8]) -> Result<Option<&[u8]>, String> {
    if !Parser::is_component(bytes) {
        return Err("agent artifact is not a WebAssembly component".into());
    }
    let mut reader = BinaryReader::new(&bytes[8..], 8);
    let mut found = None;
    while !reader.eof() {
        let id = reader.read_u8().map_err(|e| e.to_string())?;
        let body = reader.read_reader().map_err(|e| e.to_string())?;
        if id != 0 {
            continue;
        }
        let custom = CustomSectionReader::new(body).map_err(|e| e.to_string())?;
        if !custom.name().starts_with(PREFIX) {
            continue;
        }
        if custom.name() != SECTION {
            return Err("unsupported agent catalog section version".into());
        }
        if found.replace(custom.data()).is_some() {
            return Err("duplicate outer agent catalog section".into());
        }
    }
    Ok(found)
}

impl StaticCatalog {
    /// Absence is distinct from a malformed or unsupported declaration.
    pub fn declared_in(bytes: &[u8]) -> Result<Option<Self>, String> {
        outer_catalog(bytes)?.map(Self::from_json).transpose()
    }

    pub fn from_component(bytes: &[u8]) -> Result<Self, String> {
        Self::declared_in(bytes)?
            .ok_or_else(|| "missing outer microcrab:agent-catalog@1 section".into())
    }

    /// Append only after composition, before validation, hashing and installation.
    pub fn append_to(&self, bytes: &mut Vec<u8>) -> Result<(), String> {
        if outer_catalog(bytes)?.is_some() {
            return Err("component already contains an agent catalog".into());
        }
        let data = serde_json::to_vec(&self.0).map_err(|e| e.to_string())?;
        if data.len() > MAX_BYTES {
            return Err("encoded agent catalog exceeds 1 MiB".into());
        }
        CustomSection {
            name: SECTION.into(),
            data: data.into(),
        }
        .append_to_component(bytes);
        Ok(())
    }
}
