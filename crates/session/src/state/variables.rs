//! Custom values, governance, and frozen checkpoint encoding provenance.
use crate::Error;
use microcrab_protocol::{
    ScopedVariableSet, VariableMetadata, VariablePersistence, VariableRole, VariableVisibility,
    VariablesChange,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};
use std::{collections::BTreeMap, fmt};

use std::sync::Arc;

#[derive(Clone, PartialEq)]
struct Variable {
    value: Value,
    public_value: Value,
    metadata: VariableMetadata,
}
impl Variable {
    fn new(name: &str, value: Value, mut metadata: VariableMetadata) -> Self {
        metadata.normalize();
        let public_value = if metadata.visibility == VariableVisibility::Secret {
            Value::String(microcrab_protocol::secret_placeholder(name))
        } else {
            value.clone()
        };
        Self {
            value,
            public_value,
            metadata,
        }
    }
    fn public_value(&self) -> Value {
        self.public_value.clone()
    }
    fn set_value(&mut self, value: Value) {
        self.public_value = if self.metadata.visibility == VariableVisibility::Secret {
            self.public_value.clone()
        } else {
            value.clone()
        };
        self.value = value;
    }
    fn public_value_ref(&self) -> &Value {
        &self.public_value
    }
}

/// Immutable, non-serializable Secret values captured for one authorized operation.
/// Only the dispatch/output owners in this crate can inspect plaintext.
#[derive(Clone)]
pub(crate) struct SecretSnapshot {
    entries: Arc<Vec<(String, String)>>,
    vault_status: super::vault::VaultUnlockStatus,
}
impl SecretSnapshot {
    pub(crate) fn from_arc_and_status(
        entries: Arc<Vec<(String, String)>>,
        vault_status: super::vault::VaultUnlockStatus,
    ) -> Self {
        Self {
            entries,
            vault_status,
        }
    }
    pub(crate) fn vault_status(&self) -> super::vault::VaultUnlockStatus {
        self.vault_status
    }
    pub(crate) fn lookup(&self, key: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.as_str())
    }
    pub(crate) fn entries(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
    }
}
impl std::fmt::Debug for SecretSnapshot {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SecretSnapshot")
            .field(
                "keys",
                &self.entries.iter().map(|(key, _)| key).collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

/// One consistent custom-variable view for pre-permission injection.
/// Secret and invisible entries are identities only; their values are not copied.
#[derive(Clone, Debug)]
pub(crate) struct InjectionView {
    visible: BTreeMap<String, Value>,
    invisible: std::collections::BTreeSet<String>,
    secret: std::collections::BTreeSet<String>,
}
impl InjectionView {
    pub(crate) fn lookup(&self, key: &str) -> InjectionKey<'_> {
        if let Some(value) = self.visible.get(key) {
            InjectionKey::Visible(value)
        } else if self.invisible.contains(key) {
            InjectionKey::Invisible
        } else if self.secret.contains(key) {
            InjectionKey::Secret
        } else {
            InjectionKey::Missing
        }
    }
}
pub(crate) enum InjectionKey<'a> {
    Visible(&'a Value),
    Invisible,
    Secret,
    Missing,
}
#[cfg(test)]
impl InjectionView {
    pub(crate) fn fixture(
        visible: BTreeMap<String, Value>,
        invisible: std::collections::BTreeSet<String>,
        secret: std::collections::BTreeSet<String>,
    ) -> Self {
        Self {
            visible,
            invisible,
            secret,
        }
    }
}

/// Outcome metadata returned after writing an Agent-owned ordinary variable.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct AgentOrdinaryWriteOutcome {
    pub(crate) bytes: usize,
    pub(crate) truncated: bool,
    pub(crate) degraded_to_text: bool,
    pub(crate) evicted_keys: Vec<String>,
}

#[derive(Clone, Default, PartialEq)]
pub struct Variables {
    // Frozen hashes include insertion order and omitted governance fields.
    entries: Vec<(String, Variable)>,
    historical_metadata: Option<BTreeMap<String, Value>>,
}

impl Variables {
    pub fn new(value: Value) -> Result<Self, Error> {
        let Value::Object(values) = value else {
            return Err(Error::config("runtime state must be a JSON object"));
        };
        let mut variables = Self::default();
        for (key, value) in values {
            super::access::validate_custom_key(&key)?;
            variables.insert(key, value);
        }
        Ok(variables)
    }

    pub fn as_value(&self) -> Value {
        Value::Object(
            self.entries
                .iter()
                .filter(|(_, entry)| {
                    matches!(
                        entry.metadata.visibility,
                        VariableVisibility::Visible | VariableVisibility::Secret
                    )
                })
                .map(|(key, entry)| (key.clone(), entry.public_value()))
                .collect(),
        )
    }
    /// Only a detached projection clone may expose ordinary invisible values;
    /// Secret values remain placeholders even in explicit owner inspection.
    pub(super) fn expose_for_inspection(&mut self) {
        for (_, entry) in &mut self.entries {
            if entry.metadata.visibility == VariableVisibility::Invisible {
                entry.metadata.visibility = VariableVisibility::Visible;
            }
        }
    }
    /// All custom values, including invisible entries, with Secrets always masked.
    pub fn all_values(&self) -> Value {
        Value::Object(
            self.entries
                .iter()
                .map(|(key, entry)| (key.clone(), entry.public_value()))
                .collect(),
        )
    }
    /// Bootstrap is a read-only value projection, never the checkpoint wire
    /// encoding (which also carries private values and governance metadata).
    #[cfg(feature = "wasm")]
    pub(crate) fn resolve_bootstrap(&self) -> Result<String, Error> {
        let visible = self
            .entries
            .iter()
            .filter(|(key, entry)| {
                key != crate::admission::variables::EXECUTION_CAPACITY_KEY
                    && entry.metadata.visibility == VariableVisibility::Visible
                    && entry.metadata.persistence != VariablePersistence::Ephemeral
            })
            .map(|(key, entry)| (key, &entry.value))
            .collect::<BTreeMap<_, _>>();
        Ok(serde_json::to_string(&visible)?)
    }

    pub(crate) fn injection_view(&self) -> InjectionView {
        let mut visible = BTreeMap::new();
        let mut invisible = std::collections::BTreeSet::new();
        let mut secret = std::collections::BTreeSet::new();
        for (key, entry) in &self.entries {
            // An inherited value shadowed by the framework is not injectable.
            if key == crate::admission::variables::EXECUTION_CAPACITY_KEY {
                continue;
            }
            match entry.metadata.visibility {
                VariableVisibility::Visible => {
                    visible.insert(key.clone(), entry.value.clone());
                }
                VariableVisibility::Invisible => {
                    invisible.insert(key.clone());
                }
                VariableVisibility::Secret => {
                    secret.insert(key.clone());
                }
            }
        }
        InjectionView {
            visible,
            invisible,
            secret,
        }
    }
    pub(crate) fn secret_snapshot(&self) -> SecretSnapshot {
        SecretSnapshot {
            entries: Arc::new(
                self.entries
                    .iter()
                    .filter(|(_, entry)| entry.metadata.visibility == VariableVisibility::Secret)
                    .filter_map(|(key, entry)| {
                        entry
                            .value
                            .as_str()
                            .map(|value| (key.clone(), value.to_owned()))
                    })
                    .collect(),
            ),
            vault_status: super::vault::VaultUnlockStatus::Unlocked,
        }
    }
    pub(super) fn is_secret(&self, key: &str) -> bool {
        self.entries.iter().any(|(name, entry)| {
            name == key && entry.metadata.visibility == VariableVisibility::Secret
        })
    }
    pub fn metadata(&self) -> BTreeMap<String, VariableMetadata> {
        self.entries
            .iter()
            .map(|(key, entry)| (key.clone(), entry.metadata.clone()))
            .collect()
    }
    pub(crate) fn persisted_invisible(&self) -> Map<String, Value> {
        self.entries
            .iter()
            .filter(|(_, entry)| {
                entry.metadata.visibility == VariableVisibility::Invisible
                    && entry.metadata.persistence == VariablePersistence::Persisted
            })
            .map(|(key, entry)| (key.clone(), entry.value.clone()))
            .collect()
    }
    pub(crate) fn persisted_metadata(&self) -> BTreeMap<String, Value> {
        if let Some(raw) = &self.historical_metadata {
            return raw.clone();
        }
        self.entries
            .iter()
            .filter(|(_, entry)| entry.metadata.persistence == VariablePersistence::Persisted)
            .map(|(key, entry)| (key.clone(), serde_json::json!(entry.metadata)))
            .collect()
    }
    /// Called only after immutable checkpoint validation has succeeded.
    pub(crate) fn activate(&mut self) {
        self.historical_metadata = None;
        for (_, entry) in &mut self.entries {
            entry.metadata.normalize();
        }
    }
    pub(crate) fn restore_metadata(
        &mut self,
        raw: BTreeMap<String, Value>,
        invisible: Map<String, Value>,
    ) -> Result<(), Error> {
        for (name, value) in invisible {
            // Historical checkpoints could use this name before it became a
            // framework key. Keep their bytes; the live projection owns the key.
            if name != crate::admission::variables::EXECUTION_CAPACITY_KEY {
                super::access::validate_custom_key(&name)?;
            }
            if self.get_all(&name).is_some() {
                return Err(Error::config("duplicate persisted variable name"));
            }
            let encoded = raw
                .get(&name)
                .ok_or_else(|| Error::config("missing invisible variable metadata"))?;
            let metadata: VariableMetadata = serde_json::from_value(encoded.clone())?;
            if metadata.visibility != VariableVisibility::Invisible
                || metadata.persistence != VariablePersistence::Persisted
            {
                return Err(Error::config(
                    "invalid persisted invisible variable attributes",
                ));
            }
            let variable = Variable::new(&name, value, metadata);
            self.put(name, variable);
        }
        for (name, encoded) in &raw {
            let metadata: VariableMetadata = serde_json::from_value(encoded.clone())?;
            let Some((_, entry)) = self.entries.iter_mut().find(|(key, _)| key == name) else {
                return Err(Error::config("metadata without a persisted variable"));
            };
            if metadata.persistence != VariablePersistence::Persisted
                || metadata.visibility != entry.metadata.visibility
            {
                return Err(Error::config(
                    "persisted variable metadata disagrees with its value scope",
                ));
            }
            entry.metadata = metadata;
        }
        self.historical_metadata = Some(raw);
        Ok(())
    }
    pub(crate) fn clear_ephemeral(&mut self) {
        self.entries
            .retain(|(_, entry)| entry.metadata.persistence != VariablePersistence::Ephemeral);
    }
    /// Restore `PublicSecretHandles` placeholders (and backing plaintext `Value`)
    /// after unlocking `SecretOrigin::{Client, Agent}` entries. Returns `true` if any inserted.
    pub(crate) fn restore_vault_handles(&mut self, store: &super::vault::VaultSecretStore) -> bool {
        let mut restored = false;
        for entry in store.entries() {
            let owner = match entry.origin {
                super::vault::SecretOrigin::Client => VariableRole::Client,
                super::vault::SecretOrigin::Agent => VariableRole::Agent,
                super::vault::SecretOrigin::Vault => continue,
            };
            if let Ok(raw_utf8) = std::str::from_utf8(&entry.raw_bytes) {
                restored |= self.restore_secret_handle(&entry.slot_id, raw_utf8, owner);
            }
        }
        restored
    }
    fn restore_secret_handle(
        &mut self,
        key: &str,
        raw_utf8_value: &str,
        owner: VariableRole,
    ) -> bool {
        if !microcrab_protocol::valid_secret_key(key) {
            return false;
        }
        if self.entries.iter().any(|(name, _)| name == key) {
            return false;
        }
        self.put(
            key.to_owned(),
            Variable::new(
                key,
                Value::String(raw_utf8_value.to_owned()),
                VariableMetadata {
                    visibility: VariableVisibility::Secret,
                    persistence: VariablePersistence::Ephemeral,
                    owner,
                    editors: vec![owner],
                },
            ),
        );
        true
    }
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.entries
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, entry)| entry)
            .filter(|entry| entry.metadata.visibility != VariableVisibility::Invisible)
            .map(|entry| entry.public_value_ref())
    }
    pub fn get_all(&self, key: &str) -> Option<&Value> {
        self.entries
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, entry)| entry)
            .map(|entry| entry.public_value_ref())
    }
    fn insert(&mut self, key: String, value: Value) {
        self.activate();
        if let Some((_, entry)) = self.entries.iter_mut().find(|(name, _)| name == &key) {
            entry.set_value(value);
        } else {
            let variable = Variable::new(
                &key,
                value,
                VariableMetadata {
                    editors: vec![VariableRole::Client],
                    ..Default::default()
                },
            );
            self.put(key, variable);
        }
    }
    pub(crate) fn receipt_change(&self, change: &VariablesChange) -> VariablesChange {
        let mut safe = change.without_ephemeral();
        safe.set.retain(|name, _| {
            !self.entries.iter().any(|(key, entry)| {
                key == name && entry.metadata.persistence == VariablePersistence::Ephemeral
            })
        });
        safe
    }
    /// The caller stages this on a clone and admits its total size before publish.
    pub(crate) fn change(
        &mut self,
        change: &VariablesChange,
        actor: VariableRole,
    ) -> Result<(), Error> {
        for name in &change.remove {
            if let Some((_, entry)) = self.entries.iter().find(|(key, _)| key == name) {
                let client_may_delete_agent = actor == VariableRole::Client
                    && entry.metadata.owner == VariableRole::Agent
                    && (entry.metadata.visibility == VariableVisibility::Secret
                        || entry.metadata.editors.contains(&VariableRole::Client));
                if entry.metadata.owner != actor && !client_may_delete_agent {
                    return Err(Error::VariableForbidden(
                        format!(
                            "only owner {:?} may delete variable {name}; caller is {actor:?}",
                            entry.metadata.owner
                        )
                        .into(),
                    ));
                }
            }
            self.remove(name);
        }
        for (name, value) in &change.set {
            if let Some((_, entry)) = self.entries.iter_mut().find(|(key, _)| key == name) {
                if !entry.metadata.editors.contains(&actor) && entry.metadata.owner != actor {
                    return Err(Error::VariableForbidden(
                        format!(
                            "caller {actor:?} is not an editor of variable {name}; owner is {:?}",
                            entry.metadata.owner
                        )
                        .into(),
                    ));
                }
                if entry.metadata.visibility == VariableVisibility::Secret {
                    crate::admission::variables::validate_secret(name, value)?;
                }
                entry.set_value(value.clone());
            } else {
                let variable = Variable::new(
                    name,
                    value.clone(),
                    VariableMetadata {
                        owner: actor,
                        editors: vec![actor],
                        ..Default::default()
                    },
                );
                self.put(name.clone(), variable);
            }
        }
        for entry in &change.scoped_set {
            self.change_scoped(entry, actor)?;
        }
        self.activate();
        Ok(())
    }
    fn change_scoped(&mut self, set: &ScopedVariableSet, actor: VariableRole) -> Result<(), Error> {
        let existing = self
            .entries
            .iter()
            .find(|(name, _)| name == &set.name)
            .map(|(_, entry)| entry.metadata.clone());
        if set.visibility == VariableVisibility::Secret
            || existing
                .as_ref()
                .is_some_and(|metadata| metadata.visibility == VariableVisibility::Secret)
        {
            let Some(previous) = existing.as_ref() else {
                return Err(Error::config(
                    "Secret creation requires a Client secret sideband write",
                ));
            };
            if actor != VariableRole::Client
                || previous.visibility != VariableVisibility::Secret
                || set.visibility != VariableVisibility::Secret
                || set.persistence != VariablePersistence::Ephemeral
                || set
                    .editors
                    .as_ref()
                    .is_some_and(|editors| editors.iter().any(|role| *role != VariableRole::Client))
            {
                return Err(Error::config(
                    "Secret scope and Client-only governance cannot be changed",
                ));
            }
            crate::admission::variables::validate_secret(&set.name, &set.value)?;
        }
        let mut metadata = existing.clone().unwrap_or(VariableMetadata {
            owner: actor,
            editors: vec![actor],
            ..Default::default()
        });
        metadata.visibility = set.visibility;
        metadata.persistence = set.persistence;
        if let Some(editors) = &set.editors {
            metadata.editors = editors.clone();
        }
        metadata.normalize();
        if let Some(mut previous) = existing {
            previous.normalize();
            if previous.owner != actor {
                if !previous.editors.contains(&actor) {
                    return Err(Error::VariableForbidden(
                        format!(
                            "caller {actor:?} is not an editor of variable {}; owner is {:?}",
                            set.name, previous.owner
                        )
                        .into(),
                    ));
                }
                if metadata != previous {
                    return Err(Error::VariableForbidden(format!("only owner {:?} may change scope or editors of variable {}; caller is {actor:?}", previous.owner, set.name).into()));
                }
            }
        }
        self.put(
            set.name.clone(),
            Variable::new(&set.name, set.value.clone(), metadata),
        );
        Ok(())
    }
    pub(crate) fn metadata_for(&self, key: &str) -> Option<&VariableMetadata> {
        self.entries
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, entry)| &entry.metadata)
    }
    /// Upsert an Agent-owned ordinary (`visible`/`invisible`) variable with `64 KiB`
    /// UTF-8 tail truncation and `512 KiB` FIFO eviction of oldest Agent ordinary keys.
    /// `editors` defaults to `[Agent, Client]` so users can manually edit and delete it.
    pub(crate) fn upsert_agent_ordinary(
        &mut self,
        key: &str,
        mut value: Value,
        visibility: VariableVisibility,
        degrade_large_json_to_text: bool,
    ) -> Result<AgentOrdinaryWriteOutcome, Error> {
        use crate::admission::variables::{
            MAX_AGENT_VARIABLE_BYTES, MAX_AGENT_VARIABLES_TOTAL_BYTES, truncate_utf8_tail,
        };
        if visibility == VariableVisibility::Secret {
            return Err(Error::config(
                "direct Agent variable write cannot create Secret variables; use _into on the producing tool call",
            ));
        }
        crate::admission::variables::validate_custom_key(key)?;
        if let Some((_, existing)) = self.entries.iter().find(|(name, _)| name == key) {
            if existing.metadata.visibility == VariableVisibility::Secret {
                return Err(Error::VariableForbidden(
                    format!("cannot overwrite Secret variable {key} with an ordinary value").into(),
                ));
            }
            if existing.metadata.owner != VariableRole::Agent
                && !existing.metadata.editors.contains(&VariableRole::Agent)
            {
                return Err(Error::VariableForbidden(
                    format!(
                        "caller Agent is not an editor of variable {key}; owner is {:?}",
                        existing.metadata.owner
                    )
                    .into(),
                ));
            }
        }
        let mut truncated = false;
        let mut degraded_to_text = false;
        let mut bytes = match &value {
            Value::String(text) => text.len(),
            other => serde_json::to_vec(other)?.len(),
        };
        if bytes > MAX_AGENT_VARIABLE_BYTES {
            match value {
                Value::String(text) => {
                    let (tail, cut) = truncate_utf8_tail(&text, MAX_AGENT_VARIABLE_BYTES);
                    bytes = tail.len();
                    truncated = cut;
                    value = Value::String(tail.to_owned());
                }
                other if degrade_large_json_to_text => {
                    let serialized = serde_json::to_string(&other)?;
                    let (tail, cut) = truncate_utf8_tail(&serialized, MAX_AGENT_VARIABLE_BYTES);
                    bytes = tail.len();
                    truncated = cut;
                    degraded_to_text = true;
                    value = Value::String(tail.to_owned());
                }
                _ => {
                    return Err(crate::budget::reject(
                        crate::LimitKind::ToolOutput,
                        "structured Agent variable exceeds 64 KiB limit; store large payloads in reference",
                    ));
                }
            }
        }
        let existing_meta = self.metadata_for(key).cloned();
        let metadata = match existing_meta {
            Some(mut meta) => {
                if meta.owner == VariableRole::Agent {
                    meta.visibility = visibility;
                    meta.persistence = VariablePersistence::Persisted;
                    meta.normalize();
                } else if meta.visibility != visibility {
                    return Err(Error::VariableForbidden(
                        format!(
                            "only owner {:?} may change visibility of variable {key}; caller is Agent",
                            meta.owner
                        )
                        .into(),
                    ));
                }
                meta
            }
            None => VariableMetadata {
                visibility,
                persistence: VariablePersistence::Persisted,
                owner: VariableRole::Agent,
                editors: vec![VariableRole::Agent, VariableRole::Client],
            },
        };
        // Move to back to preserve FIFO/LRU recency ordering for Agent ordinary pool eviction.
        self.entries.retain(|(name, _)| name != key);
        self.entries
            .push((key.to_owned(), Variable::new(key, value, metadata)));
        let mut evicted_keys = Vec::new();
        let entry_byte_len = |v: &Variable| -> usize {
            match &v.value {
                Value::String(text) => text.len(),
                other => serde_json::to_vec(other).map_or(0, |b| b.len()),
            }
        };
        let mut total_bytes: usize = self
            .entries
            .iter()
            .filter(|(_, e)| {
                e.metadata.owner == VariableRole::Agent
                    && e.metadata.visibility != VariableVisibility::Secret
            })
            .map(|(_, e)| entry_byte_len(e))
            .sum();
        while total_bytes > MAX_AGENT_VARIABLES_TOTAL_BYTES {
            let Some(victim_idx) = self.entries.iter().position(|(name, e)| {
                name != key
                    && e.metadata.owner == VariableRole::Agent
                    && e.metadata.visibility != VariableVisibility::Secret
            }) else {
                break;
            };
            let (victim_key, victim) = self.entries.remove(victim_idx);
            total_bytes = total_bytes.saturating_sub(entry_byte_len(&victim));
            evicted_keys.push(victim_key);
        }
        self.activate();
        Ok(AgentOrdinaryWriteOutcome {
            bytes,
            truncated,
            degraded_to_text,
            evicted_keys,
        })
    }
    /// Upsert an Agent `_into`-captured Secret handle (`owner: Agent`, `editors: [Agent]`).
    pub(crate) fn upsert_agent_captured_secret(
        &mut self,
        key: &str,
        raw_utf8: &str,
    ) -> Result<(), Error> {
        crate::admission::variables::validate_custom_key(key)?;
        crate::admission::variables::validate_secret(key, &Value::String(raw_utf8.to_owned()))?;
        if let Some((_, existing)) = self.entries.iter().find(|(name, _)| name == key)
            && (existing.metadata.owner != VariableRole::Agent
                || existing.metadata.visibility != VariableVisibility::Secret)
        {
            return Err(Error::VariableForbidden(
                format!("cannot overwrite variable {key} with an Agent-captured secret").into(),
            ));
        }
        self.put(
            key.to_owned(),
            Variable::new(
                key,
                Value::String(raw_utf8.to_owned()),
                VariableMetadata {
                    visibility: VariableVisibility::Secret,
                    persistence: VariablePersistence::Ephemeral,
                    owner: VariableRole::Agent,
                    editors: vec![VariableRole::Agent],
                },
            ),
        );
        self.activate();
        Ok(())
    }
    /// Remove an Agent-owned variable (ordinary or Agent-captured secret).
    pub(crate) fn remove_agent_owned(&mut self, key: &str) -> Result<bool, Error> {
        crate::admission::variables::validate_custom_key(key)?;
        let Some((_, entry)) = self.entries.iter().find(|(name, _)| name == key) else {
            return Ok(false);
        };
        if entry.metadata.owner != VariableRole::Agent {
            return Err(Error::VariableForbidden(
                format!(
                    "only owner {:?} may delete variable {key}; caller is Agent",
                    entry.metadata.owner
                )
                .into(),
            ));
        }
        self.remove(key);
        Ok(true)
    }
    pub(super) fn write_secrets(&mut self, values: &BTreeMap<String, String>) -> Result<(), Error> {
        if !(1..=8).contains(&values.len()) {
            return Err(Error::config("Secret writes require 1..8 keys"));
        }
        for (key, value) in values {
            crate::admission::variables::validate_custom_key(key)?;
            crate::admission::variables::validate_secret(key, &Value::String(value.clone()))?;
            if self.entries.iter().any(|(name, entry)| {
                name == key
                    && (entry.metadata.visibility != VariableVisibility::Secret
                        || entry.metadata.owner != VariableRole::Client)
            }) {
                return Err(Error::config("secret_key_conflict"));
            }
        }
        for (key, value) in values {
            self.put(
                key.clone(),
                Variable::new(
                    key,
                    Value::String(value.clone()),
                    VariableMetadata {
                        visibility: VariableVisibility::Secret,
                        persistence: VariablePersistence::Ephemeral,
                        owner: VariableRole::Client,
                        editors: vec![VariableRole::Client],
                    },
                ),
            );
        }
        self.activate();
        Ok(())
    }
    fn put(&mut self, name: String, value: Variable) {
        if let Some((_, entry)) = self.entries.iter_mut().find(|(key, _)| key == &name) {
            *entry = value;
        } else {
            self.entries.push((name, value));
        }
    }
    pub fn remove(&mut self, key: &str) {
        if self.get_all(key).is_some() {
            self.activate();
            self.entries.retain(|(name, _)| name != key);
        }
    }
}
impl Serialize for Variables {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let values: Map<String, Value> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.metadata.visibility == VariableVisibility::Visible)
            .map(|(key, entry)| (key.clone(), entry.value.clone()))
            .collect();
        values.serialize(serializer)
    }
}
impl<'de> Deserialize<'de> for Variables {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let values = Map::<String, Value>::deserialize(deserializer)?;
        let mut variables = Self::default();
        for (name, value) in values {
            let variable = Variable::new(&name, value, VariableMetadata::default());
            variables.put(name, variable);
        }
        variables.historical_metadata = Some(BTreeMap::new());
        Ok(variables)
    }
}
impl fmt::Debug for Variables {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Variables")
            .field("values", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admission::variables::{
        MAX_AGENT_VARIABLE_BYTES, MAX_AGENT_VARIABLES_TOTAL_BYTES, truncate_utf8_tail,
    };
    use serde_json::json;

    #[test]
    fn utf8_tail_ring_and_agent_fifo_eviction_preserve_client_and_secret() {
        let multibyte = "你好世界".repeat(10_000); // 120,000 bytes
        let (tail, cut) = truncate_utf8_tail(&multibyte, MAX_AGENT_VARIABLE_BYTES);
        assert!(cut);
        assert!(tail.len() <= MAX_AGENT_VARIABLE_BYTES);
        assert!(tail.ends_with("你好世界"));

        let mut vars = Variables::default();
        vars.change(
            &VariablesChange {
                set: [("CLIENT_KEEP".into(), json!("stay"))]
                    .into_iter()
                    .collect(),
                ..Default::default()
            },
            VariableRole::Client,
        )
        .unwrap();
        vars.upsert_agent_captured_secret("AGENT_SECRET", "s3cr3t!")
            .unwrap();

        let chunk = "x".repeat(MAX_AGENT_VARIABLE_BYTES);
        let mut last_evicted = Vec::new();
        for i in 0..10 {
            let outcome = vars
                .upsert_agent_ordinary(
                    &format!("ITEM_{i}"),
                    Value::String(chunk.clone()),
                    VariableVisibility::Visible,
                    true,
                )
                .unwrap();
            last_evicted.extend(outcome.evicted_keys);
        }
        assert!(last_evicted.contains(&"ITEM_0".to_owned()));
        assert!(vars.get("ITEM_9").is_some());
        assert_eq!(vars.get("CLIENT_KEEP"), Some(&json!("stay")));
        assert!(vars.get_all("AGENT_SECRET").is_some());
        let total: usize = vars
            .metadata()
            .iter()
            .filter(|(_, m)| {
                m.owner == VariableRole::Agent && m.visibility != VariableVisibility::Secret
            })
            .filter_map(|(k, _)| vars.get(k).and_then(Value::as_str).map(str::len))
            .sum();
        assert!(total <= MAX_AGENT_VARIABLES_TOTAL_BYTES);
    }
}
