//! Shared in-process exclusive writer admission registry and drop leases.
#![cfg_attr(
    not(any(feature = "storage-file", feature = "storage-sqlite")),
    allow(dead_code)
)]

use microcrab_session::Error;
use std::{
    collections::HashSet,
    hash::Hash,
    sync::{Mutex, MutexGuard, OnceLock},
};

pub(crate) struct RegistryState<K, E = ()> {
    pub(crate) writers: HashSet<K>,
    pub(crate) extra: E,
}

impl<K, E: Default> Default for RegistryState<K, E> {
    fn default() -> Self {
        Self {
            writers: HashSet::new(),
            extra: E::default(),
        }
    }
}

pub(crate) struct WriterRegistry<K: 'static, E: 'static = ()>(OnceLock<Mutex<RegistryState<K, E>>>);

impl<K: 'static, E: Default + 'static> WriterRegistry<K, E> {
    pub(crate) const fn new() -> Self {
        Self(OnceLock::new())
    }

    pub(crate) fn lock(&'static self) -> MutexGuard<'static, RegistryState<K, E>> {
        self.0
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    pub(crate) fn try_lock_checked(
        &'static self,
        on_poison: impl FnOnce() -> Error,
    ) -> Result<MutexGuard<'static, RegistryState<K, E>>, Error> {
        self.0
            .get_or_init(Default::default)
            .lock()
            .map_err(|_| on_poison())
    }
}

impl<K: Eq + Hash + Clone + 'static, E: Default + 'static> WriterRegistry<K, E> {
    #[cfg(feature = "storage-sqlite")]
    pub(crate) fn acquire(
        &'static self,
        key: K,
        conflict: impl FnOnce() -> Error,
    ) -> Result<WriterLease<K, E>, Error> {
        if !self.lock().writers.insert(key.clone()) {
            return Err(conflict());
        }
        Ok(WriterLease {
            registry: self,
            key,
        })
    }

    pub(crate) fn lease(&'static self, key: K) -> WriterLease<K, E> {
        WriterLease {
            registry: self,
            key,
        }
    }
}

pub(crate) struct WriterLease<K: Eq + Hash + 'static, E: Default + 'static = ()> {
    registry: &'static WriterRegistry<K, E>,
    pub(crate) key: K,
}

impl<K: Eq + Hash + 'static, E: Default + 'static> Drop for WriterLease<K, E> {
    fn drop(&mut self) {
        self.registry.lock().writers.remove(&self.key);
    }
}
