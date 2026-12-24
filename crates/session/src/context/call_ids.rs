//! Live duplicate checks use one index. Immutable captures share the corresponding
//! insertion history and materialize an ordered set only for a full read or edit.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::ops::{Deref, DerefMut};
use std::sync::{Arc, OnceLock};

#[derive(Clone, Debug, Default)]
pub(super) struct CallIdIndex {
    ids: HashSet<String>,
    snapshot: SnapshotCallIds,
}

impl CallIdIndex {
    pub(super) fn from_validated(ids: HashSet<String>, snapshot: SnapshotCallIds) -> Self {
        Self { ids, snapshot }
    }

    pub(super) fn contains(&self, id: &str) -> bool {
        self.ids.contains(id)
    }

    pub(super) fn insert(&mut self, id: String) -> bool {
        if !self.ids.insert(id.clone()) {
            return false;
        }
        // Only this indexed insertion can create a descendant. Edits through
        // the public set API always detach and lose their ancestry.
        let current = &mut self.snapshot;
        if Arc::get_mut(&mut current.0).is_none() {
            current.0 = Arc::new(CallSegment {
                prior: current.len(),
                parent: Some(current.0.clone()),
                additions: BTreeSet::new(),
            });
        }
        let segment = Arc::get_mut(&mut current.0).expect("exclusive live call segment");
        current.1.take();
        segment.additions.insert(id);
        true
    }

    pub(super) fn snapshot(&self) -> SnapshotCallIds {
        self.snapshot.clone()
    }
}

#[derive(Default)]
struct CallSegment {
    parent: Option<Arc<CallSegment>>,
    prior: usize,
    additions: BTreeSet<String>,
}

impl Drop for CallSegment {
    fn drop(&mut self) {
        let mut parent = self.parent.take();
        while let Some(mut segment) = parent.and_then(Arc::into_inner) {
            parent = segment.parent.take();
        }
    }
}

/// A snapshot's sorted call IDs. Its wire form is the same sorted string array
/// as a BTreeSet. Deserialization never recreates a live append certificate.
#[derive(Default)]
pub struct SnapshotCallIds(Arc<CallSegment>, OnceLock<BTreeSet<String>>);

impl Clone for SnapshotCallIds {
    fn clone(&self) -> Self {
        // A full read must not pin a materialized set in every ancestor.
        Self(self.0.clone(), OnceLock::new())
    }
}

impl SnapshotCallIds {
    pub fn len(&self) -> usize {
        self.0.prior + self.0.additions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub(super) fn same_capture(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0) || (self.is_empty() && other.is_empty())
    }

    /// Return the exact sorted additions on a certified branch. An unrelated
    /// capture needs an ordinary set comparison, even when the sizes match.
    pub fn additions_since(&self, previous: &Self) -> Option<Vec<String>> {
        if self.same_capture(previous) {
            return Some(Vec::new());
        }
        let mut segment = &self.0;
        let mut delta = Vec::new();
        while !Arc::ptr_eq(segment, &previous.0) {
            if segment.prior < previous.len() {
                return None;
            }
            let parent = segment.parent.as_ref()?;
            delta.extend(segment.additions.iter().cloned());
            segment = parent;
        }
        delta.sort_unstable();
        Some(delta)
    }
}

impl Deref for SnapshotCallIds {
    type Target = BTreeSet<String>;

    fn deref(&self) -> &Self::Target {
        if self.0.parent.is_none() {
            return &self.0.additions;
        }
        self.1.get_or_init(|| {
            let mut ids = BTreeSet::new();
            let mut current = Some(self.0.as_ref());
            while let Some(segment) = current {
                ids.extend(segment.additions.iter().cloned());
                current = segment.parent.as_deref();
            }
            ids
        })
    }
}

impl DerefMut for SnapshotCallIds {
    fn deref_mut(&mut self) -> &mut Self::Target {
        if self.0.parent.is_some() || Arc::get_mut(&mut self.0).is_none() {
            *self = Self::from((**self).clone());
        }
        &mut Arc::get_mut(&mut self.0)
            .expect("detached snapshot call set")
            .additions
    }
}

impl From<BTreeSet<String>> for SnapshotCallIds {
    fn from(ids: BTreeSet<String>) -> Self {
        let root = CallSegment {
            parent: None,
            prior: 0,
            additions: ids,
        };
        Self(Arc::new(root), OnceLock::new())
    }
}

impl FromIterator<String> for SnapshotCallIds {
    fn from_iter<I: IntoIterator<Item = String>>(ids: I) -> Self {
        Self::from(ids.into_iter().collect::<BTreeSet<_>>())
    }
}

impl PartialEq for SnapshotCallIds {
    fn eq(&self, other: &Self) -> bool {
        self.same_capture(other) || (self.len() == other.len() && **self == **other)
    }
}

impl Eq for SnapshotCallIds {}

impl std::fmt::Debug for SnapshotCallIds {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.deref().fmt(formatter)
    }
}

impl Serialize for SnapshotCallIds {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.deref().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SnapshotCallIds {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        BTreeSet::deserialize(deserializer).map(Self::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indexed_captures_do_not_flatten_prior_calls_and_drop_iteratively() {
        let mut index = CallIdIndex::default();
        let mut prior = index.snapshot();
        for n in 0..10_000 {
            let id = format!("call-{n}");
            assert!(index.insert(id.clone()));
            assert!(!index.insert(id.clone()));
            let next = index.snapshot();
            assert_eq!(next.additions_since(&prior), Some(vec![id]));
            assert_eq!(next.len(), n + 1);
            assert!(prior.1.get().is_none() && next.1.get().is_none());
            prior = next;
        }
        let wire = serde_json::to_vec(&prior).unwrap();
        let expected = index.ids.iter().collect::<BTreeSet<_>>();
        assert_eq!(wire, serde_json::to_vec(&expected).unwrap());
        let detached: SnapshotCallIds = serde_json::from_slice(&wire).unwrap();
        assert_eq!(prior, detached);
        assert!(detached.additions_since(&prior).is_none());
        let mut edited = prior.clone();
        assert!(edited.remove("call-0"));
        assert!(edited.insert("foreign".into()));
        assert!(edited.additions_since(&prior).is_none());
        assert!(index.contains("call-0"));
        assert!(!index.contains("foreign"));
    }
}
