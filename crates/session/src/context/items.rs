//! Shared immutable Context suffixes. Only the live Context can certify an append.
//! Deserialization provenance is retained separately for exact restore validation.
use super::ContentItem;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex, OnceLock};

#[cfg(test)]
std::thread_local! {
    static CERTIFIED_PREFIX_ITEM_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(super) fn reset_certified_prefix_item_visits() {
    CERTIFIED_PREFIX_ITEM_VISITS.with(|visits| visits.set(0));
}

#[cfg(test)]
pub(super) fn certified_prefix_item_visits() -> usize {
    CERTIFIED_PREFIX_ITEM_VISITS.with(std::cell::Cell::get)
}

#[inline]
fn record_certified_prefix_item_visit() {
    #[cfg(test)]
    CERTIFIED_PREFIX_ITEM_VISITS.with(|visits| visits.set(visits.get() + 1));
}

#[inline]
fn record_certified_prefix_item_visits(count: usize) {
    #[cfg(test)]
    CERTIFIED_PREFIX_ITEM_VISITS.with(|visits| {
        visits.set(visits.get().saturating_add(count));
    });
    #[cfg(not(test))]
    let _ = count;
}

#[derive(Default)]
struct Segment {
    parent: Option<Arc<Segment>>,
    tail: Vec<ContentItem>,
    prior: usize,
}

impl Drop for Segment {
    fn drop(&mut self) {
        // Long sessions must not recurse through the entire ancestry at close.
        let mut parent = self.parent.take();
        while let Some(node) = parent.and_then(Arc::into_inner) {
            let mut node = node;
            parent = node.parent.take();
        }
    }
}

#[derive(Default)]
pub struct SnapshotItems {
    node: Arc<Segment>,
    flat: OnceLock<Vec<ContentItem>>,
    pub(super) validated: Arc<OnceLock<super::snapshot::Validation>>,
    pub(super) previous: Option<Arc<OnceLock<super::snapshot::Validation>>>,
    pub(super) measured: Option<Arc<(Vec<u8>, super::ContextUsageEvidence)>>,
    verified_restore: bool,
}

impl Clone for SnapshotItems {
    fn clone(&self) -> Self {
        Self {
            node: self.node.clone(),
            flat: OnceLock::new(),
            validated: self.validated.clone(),
            previous: self.previous.clone(),
            measured: self.measured.clone(),
            verified_restore: self.verified_restore,
        }
    }
}
impl SnapshotItems {
    /// Clone a reconstructed snapshot after its persistence layer verified every
    /// item against its content-addressed identity. This only records provenance.
    /// It does not validate the source items itself.
    pub fn verified_restore_clone(&self) -> Self {
        let mut restored = self.clone();
        restored.verified_restore = true;
        restored
    }

    pub(crate) fn is_verified_restore(&self) -> bool {
        self.verified_restore
    }

    pub fn len(&self) -> usize {
        self.node.prior + self.node.tail.len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub(super) fn tail(&self) -> &[ContentItem] {
        &self.node.tail
    }
    pub fn suffix_since(&self, parent: &Self) -> Option<&[ContentItem]> {
        if Arc::ptr_eq(&self.node, &parent.node) {
            return Some(&[]);
        }
        self.node
            .parent
            .as_ref()
            .filter(|p| Arc::ptr_eq(p, &parent.node))
            .map(|_| self.tail())
    }

    /// Common immutable prefix and the two remaining tails, including forks
    /// where a provisional receipt is replaced by a settled one. The caller
    /// compares only those tails using its own canonical representation.
    pub fn shared_tails<'a>(
        &'a self,
        previous: &'a Self,
    ) -> Option<(usize, &'a [ContentItem], &'a [ContentItem])> {
        if let Some(tail) = self.suffix_since(previous) {
            return Some((previous.len(), &[], tail));
        }
        if let Some(tail) = previous.suffix_since(self) {
            return Some((self.len(), tail, &[]));
        }
        let parent = self.node.parent.as_ref()?;
        let previous_parent = previous.node.parent.as_ref()?;
        Arc::ptr_eq(parent, previous_parent)
            .then(|| (self.node.prior, previous.tail(), self.tail()))
    }

    /// Certify a suffix from an exact prefix captured from the same immutable
    /// cache parent. Admission capture and final receipt capture are sibling
    /// branches so the live cache can retain its previous validation anchor.
    pub fn certified_suffix_after(&self, prefix: &Self) -> Option<&[ContentItem]> {
        if let Some(suffix) = self.suffix_since(prefix) {
            return Some(suffix);
        }
        let parent = self.node.parent.as_ref()?;
        let prefix_parent = prefix.node.parent.as_ref()?;
        if !Arc::ptr_eq(parent, prefix_parent) || prefix.node.tail.len() > self.node.tail.len() {
            return None;
        }
        for (actual, expected) in self.node.tail.iter().zip(&prefix.node.tail) {
            record_certified_prefix_item_visit();
            if actual != expected {
                return None;
            }
        }
        Some(&self.node.tail[prefix.node.tail.len()..])
    }
}
impl From<Vec<ContentItem>> for SnapshotItems {
    fn from(items: Vec<ContentItem>) -> Self {
        let mut node = Segment::default();
        node.tail = items;
        Self {
            node: Arc::new(node),
            ..Self::default()
        }
    }
}
impl std::ops::Deref for SnapshotItems {
    type Target = Vec<ContentItem>;
    fn deref(&self) -> &Self::Target {
        if self.node.parent.is_none() {
            return &self.node.tail;
        }
        self.flat.get_or_init(|| {
            let mut chunks = Vec::new();
            let mut current = Some(&*self.node);
            while let Some(segment) = current {
                chunks.push(&segment.tail);
                current = segment.parent.as_deref();
            }
            let mut result = Vec::with_capacity(self.len());
            for chunk in chunks.into_iter().rev() {
                result.extend_from_slice(chunk);
            }
            result
        })
    }
}
impl std::ops::DerefMut for SnapshotItems {
    fn deref_mut(&mut self) -> &mut Self::Target {
        if self.node.parent.is_some() || Arc::strong_count(&self.node) != 1 {
            *self = self.to_vec().into();
        }
        self.previous = None;
        self.validated = Arc::default();
        self.measured = None;
        self.verified_restore = false;
        &mut Arc::get_mut(&mut self.node)
            .expect("detached snapshot segment")
            .tail
    }
}
impl<'a> IntoIterator for &'a SnapshotItems {
    type Item = &'a ContentItem;
    type IntoIter = std::slice::Iter<'a, ContentItem>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}
impl<'a> IntoIterator for &'a mut SnapshotItems {
    type Item = &'a mut ContentItem;
    type IntoIter = std::slice::IterMut<'a, ContentItem>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter_mut()
    }
}
impl IntoIterator for SnapshotItems {
    type Item = ContentItem;
    type IntoIter = std::vec::IntoIter<ContentItem>;
    #[allow(clippy::unnecessary_to_owned)]
    fn into_iter(self) -> Self::IntoIter {
        self.to_vec().into_iter()
    }
}
impl std::fmt::Debug for SnapshotItems {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.as_slice().fmt(f)
    }
}
impl PartialEq for SnapshotItems {
    fn eq(&self, rhs: &Self) -> bool {
        Arc::ptr_eq(&self.node, &rhs.node) || self.as_slice() == rhs.as_slice()
    }
}
impl Serialize for SnapshotItems {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.as_slice().serialize(s)
    }
}
impl<'de> Deserialize<'de> for SnapshotItems {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Vec::deserialize(d).map(Self::from)
    }
}

#[derive(Default, Debug)]
pub(super) struct SnapshotCache(Mutex<SnapshotItems>);
impl Clone for SnapshotCache {
    fn clone(&self) -> Self {
        Self(Mutex::new(
            self.0.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        ))
    }
}
impl SnapshotCache {
    pub(super) fn capture(&self, items: &[ContentItem]) -> SnapshotItems {
        let mut last = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if last.is_empty() || last.len() > items.len() {
            record_certified_prefix_item_visits(items.len());
            *last = items.to_vec().into();
        } else if last.len() < items.len() {
            record_certified_prefix_item_visits(items.len() - last.len());
            let node = Segment {
                parent: Some(last.node.clone()),
                prior: last.len(),
                tail: items[last.len()..].to_vec(),
            };
            *last = SnapshotItems {
                node: Arc::new(node),
                previous: Some(last.validated.clone()),
                ..Default::default()
            };
        }
        last.clone()
    }

    /// Fork an immutable admission prefix without moving the cache's live
    /// settled baseline. The settled recovery snapshot can then append the
    /// Assistant and receipts in one validated tail.
    pub(super) fn capture_fork(&self, items: &[ContentItem]) -> Option<SnapshotItems> {
        let mut last = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if last.len() > items.len() {
            return None;
        }
        if last.is_empty() {
            // Establish the first live prefix as the cache root. Its first
            // settled snapshot takes the cold validation path once, then later
            // admissions extend a validated append baseline.
            record_certified_prefix_item_visits(items.len());
            *last = items.to_vec().into();
            return Some(last.clone());
        }
        record_certified_prefix_item_visits(items.len() - last.len());
        Some(SnapshotItems {
            node: Arc::new(Segment {
                parent: Some(last.node.clone()),
                prior: last.len(),
                tail: items[last.len()..].to_vec(),
            }),
            previous: Some(last.validated.clone()),
            ..Default::default()
        })
    }

    pub(super) fn seed(&self, items: SnapshotItems) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = items;
    }
}

impl PartialEq<Vec<ContentItem>> for SnapshotItems {
    fn eq(&self, other: &Vec<ContentItem>) -> bool {
        self.as_slice() == other.as_slice()
    }
}
#[cfg(test)]
mod tests {
    use super::super::{Context, ContextSnapshot};
    use serde_json::json;

    #[test]
    fn certified_suffix_requires_shared_immutable_ancestry() {
        let mut live = Context::new("sys".into(), vec![], 1024 * 1024).unwrap();
        live.admit_user("first", &json!({"n":1})).unwrap();
        let first = live.snapshot().unwrap();
        first.validate().unwrap();
        let mut branch = live.clone();
        live.admit_user("second", &json!({"n":2})).unwrap();
        let second = live.snapshot().unwrap();
        second.validate().unwrap();
        assert_eq!(second.items.suffix_since(&first.items).unwrap().len(), 2);
        assert!(second.items.flat.get().is_none());
        branch.admit_user("other", &json!({"n":2})).unwrap();
        let sibling = branch.snapshot().unwrap();
        assert!(sibling.items.suffix_since(&second.items).is_none());
        let (base, prior, next) = sibling.items.shared_tails(&second.items).unwrap();
        assert_eq!(base, first.items.len());
        assert_eq!(prior.len(), 2);
        assert_eq!(next.len(), 2);
        assert_eq!(prior[0], next[0]);
        assert_ne!(prior[1], next[1]);
        assert!(second.items.flat.get().is_none() && sibling.items.flat.get().is_none());
        let mut edited = second.clone();
        edited.items.remove(0);
        assert!(edited.items.suffix_since(&first.items).is_none());
        assert!(edited.validate().is_err());
        let bytes = serde_json::to_vec(&second).unwrap();
        let restored: ContextSnapshot = serde_json::from_slice(&bytes).unwrap();
        assert!(restored.items.suffix_since(&first.items).is_none());
        assert!(restored.items.shared_tails(&second.items).is_none());
        assert_eq!(restored.items, second.items);
        restored.validate().unwrap();
        let mut forged = second;
        forged.committed_state = Some(json!({"n":3}));
        assert!(forged.validate().is_err());
    }
}
