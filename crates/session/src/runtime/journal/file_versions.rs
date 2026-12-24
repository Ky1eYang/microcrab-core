//! Private bounded owner for Coding version references. This is not a file index.
//! Only explicit Host observations and conditional mutation receipts can publish.
use crate::Error;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::Arc};

const WIDTHS: [usize; 3] = [16, 20, 24];
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileVersions {
    session: String,
    revision: u64,
    generation: u64,
    salt: uuid::Uuid,
    authority: Option<Authority>,
    entries: Arc<BTreeMap<String, Entry>>,
}

impl PartialEq for FileVersions {
    fn eq(&self, other: &Self) -> bool {
        self.session == other.session
            && self.revision == other.revision
            && self.generation == other.generation
            && self.salt == other.salt
            && self.authority == other.authority
            && self.entries == other.entries
    }
}
impl Eq for FileVersions {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileVersionHeader {
    pub session: String,
    pub revision: u64,
    pub generation: u64,
    pub salt: uuid::Uuid,
    pub authority: Option<Authority>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authority {
    pub host: String,
    pub epoch: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub generation: u64,
    pub path: String,
    pub version: String,
    pub observed: bool,
}

pub(crate) fn exact(value: &str) -> bool {
    value.len() == 64 && lower_hex(value)
}

fn lower_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn token(value: &str) -> bool {
    value
        .strip_prefix("fv_")
        .is_some_and(|hex| WIDTHS.contains(&hex.len()) && lower_hex(hex))
}

fn hash_key(alias: &str, path: &str, generation: u64) -> String {
    format!("{alias}:{path}\0{generation}")
}

fn valid_entry_key(key: &str, entry: &Entry) -> bool {
    if token(key) {
        return true;
    }
    key.split_once(':').is_some_and(|(alias, _)| {
        token(alias)
            && entry.version.starts_with(&alias[3..])
            && key == hash_key(alias, &entry.path, entry.generation)
    })
}

fn field(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && !value.contains('\0')
}

impl FileVersions {
    pub fn from_parts(header: FileVersionHeader, entries: BTreeMap<String, Entry>) -> Self {
        Self {
            session: header.session,
            revision: header.revision,
            generation: header.generation,
            salt: header.salt,
            authority: header.authority,
            entries: Arc::new(entries),
        }
    }

    pub fn header(&self) -> FileVersionHeader {
        FileVersionHeader {
            session: self.session.clone(),
            revision: self.revision,
            generation: self.generation,
            salt: self.salt,
            authority: self.authority.clone(),
        }
    }

    pub fn entries(&self) -> &BTreeMap<String, Entry> {
        &self.entries
    }

    /// Return entry deltas against the persisted predecessor. Header-only clones
    /// share their immutable map, including across authority retirement.
    pub fn check_incremental_successor(
        &self,
        session: &str,
        prior: &Self,
    ) -> Result<Option<Vec<(String, Entry)>>, Error> {
        if self.session != session
            || !field(session, 4096)
            || self.salt.is_nil()
            || self.salt != prior.salt
            || self.generation > self.revision
            || self
                .authority
                .as_ref()
                .is_some_and(|authority| !field(&authority.host, 8192))
        {
            return Err(Error::config("invalid file version sidecar"));
        }
        if self.revision == prior.revision && self == prior {
            return Ok(Some(Vec::new()));
        }
        if Some(self.revision) != prior.revision.checked_add(1) {
            return Err(Error::config("file version sidecar revision conflict"));
        }
        let same_scope = self.generation == prior.generation && self.authority == prior.authority;
        let rotated = Some(self.generation) == prior.generation.checked_add(1);
        if !(same_scope || rotated) {
            return Err(Error::config("file version sidecar revision conflict"));
        }
        if Arc::ptr_eq(&self.entries, &prior.entries) {
            return Ok(Some(Vec::new()));
        }
        self.check_successor(session, Some(prior))?;
        let changed = self
            .entries
            .iter()
            .filter(|(key, entry)| prior.entries.get(*key) != Some(*entry))
            .map(|(key, entry)| (key.clone(), entry.clone()))
            .collect();
        Ok(Some(changed))
    }

    pub fn validate(&self, session: &str) -> Result<(), Error> {
        if self.session != session
            || !field(session, 4096)
            || self.salt.is_nil()
            || self.generation > self.revision
            || self
                .authority
                .as_ref()
                .is_some_and(|authority| !field(&authority.host, 8192))
            || self.entries.iter().any(|(alias, entry)| {
                !valid_entry_key(alias, entry)
                    || !field(&entry.path, 4096)
                    || !exact(&entry.version)
                    || entry.generation == 0
                    || entry.generation > self.generation
            })
        {
            return Err(Error::config("invalid file version sidecar"));
        }
        Ok(())
    }

    /// Validate even when both sides have already checked their own storage bounds.
    /// The immutable bindings themselves are tombstones, including unobserved reservations.
    pub fn check_successor(&self, session: &str, prior: Option<&Self>) -> Result<bool, Error> {
        self.validate(session)?;
        if let Some(prior) = prior {
            prior.validate(session)?;
            if self == prior {
                return Ok(false);
            }
            let same_scope =
                self.generation == prior.generation && self.authority == prior.authority;
            let rotated = Some(self.generation) == prior.generation.checked_add(1);
            if self.salt != prior.salt
                || Some(self.revision) != prior.revision.checked_add(1)
                || !(same_scope || rotated)
                || prior.entries.iter().any(|(alias, before)| {
                    self.entries.get(alias).is_none_or(|after| {
                        before.generation != after.generation
                            || before.path != after.path
                            || before.version != after.version
                            || (before.observed && !after.observed)
                            || (before.observed != after.observed
                                && after.generation != self.generation)
                    })
                })
                || self.entries.iter().any(|(alias, entry)| {
                    !prior.entries.contains_key(alias) && entry.generation != self.generation
                })
            {
                return Err(Error::config("file version sidecar revision conflict"));
            }
        } else if self.revision != 1 || self.generation != 1 || self.authority.is_none() {
            return Err(Error::config("invalid initial file version sidecar"));
        }
        Ok(true)
    }

    pub(crate) fn advance(&mut self) -> Result<(), Error> {
        self.revision = self
            .revision
            .checked_add(1)
            .ok_or_else(|| Error::config("file version revision exhausted"))?;
        Ok(())
    }

    pub(super) fn authority_bound(&self) -> bool {
        self.authority.is_some()
    }

    pub(super) fn retire(&mut self) -> Result<(), Error> {
        if self.authority.is_some() {
            self.generation = self
                .generation
                .checked_add(1)
                .ok_or_else(|| Error::config("file version scope exhausted"))?;
            self.authority = None;
        }
        Ok(())
    }

    #[cfg(any(test, feature = "wasm"))]
    pub(crate) fn matches(&self, host: &str, epoch: u64) -> bool {
        self.authority
            .as_ref()
            .is_some_and(|authority| authority.host == host && authority.epoch == epoch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovered_aliases_keep_exact_bindings_across_retirement() {
        let header = FileVersionHeader {
            session: "session".into(),
            revision: 1,
            generation: 1,
            salt: uuid::Uuid::new_v4(),
            authority: Some(Authority {
                host: "host".into(),
                epoch: 1,
            }),
        };
        let entry = Entry {
            generation: 1,
            path: "file".into(),
            version: "a".repeat(64),
            observed: true,
        };
        let alias = "fv_aaaaaaaaaaaaaaaa";
        for key in [alias.to_owned(), hash_key(alias, "file", 1)] {
            let prior = FileVersions::from_parts(
                header.clone(),
                BTreeMap::from([(key.clone(), entry.clone())]),
            );
            assert!(prior.check_successor("session", None).unwrap());
            let encoded = serde_json::to_vec(&prior).unwrap();
            let mut reopened: FileVersions = serde_json::from_slice(&encoded).unwrap();
            assert!(reopened.matches("host", 1));
            reopened.retire().unwrap();
            reopened.advance().unwrap();
            assert!(!reopened.matches("host", 1));
            assert!(reopened.check_successor("session", Some(&prior)).unwrap());
            assert_eq!(reopened.entries()[&key], entry);
            Arc::make_mut(&mut reopened.entries)
                .get_mut(&key)
                .unwrap()
                .version = "b".repeat(64);
            assert!(reopened.check_successor("session", Some(&prior)).is_err());
        }
    }
}
