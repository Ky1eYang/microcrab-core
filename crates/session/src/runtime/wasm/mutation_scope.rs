//! Session-scoped mutation ledger fence and per-invocation/travel proof scope.
use crate::observation::wasm::Phase;
use crate::runtime::journal::{
    AgentMutationRecord, EvidenceRef, HostEffectReceipt, HostEffectStatus, MAX_EVIDENCE_BLOB_BYTES,
    MAX_MUTATION_EVIDENCE_REFS, MAX_MUTATION_PATHS, MAX_MUTATION_TEXT_BYTES, MutationDirection,
    MutationInvocation, MutationLedger, PendingMutation, PendingMutationStatus, valid_sha256,
};
use crate::{Error, Journal};
use microcrab_host_api::{Host, OpContext, tool_api::ResourceApi};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::sync::{Mutex as AsyncMutex, MutexGuard as AsyncMutexGuard};
use tokio_util::sync::CancellationToken;

const TRIE_VERSION_KEY: &str = "\0__trie_v1";
const TRIE_LEAF_BUCKET_MAX: usize = 32;
const TRIE_MAX_DEPTH: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlledTrieNode {
    #[serde(rename = "\0__trie_v1")]
    version: u8,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    leaves: BTreeMap<String, Option<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    children: BTreeMap<String, EvidenceRef>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ControlledBlob {
    Trie(ControlledTrieNode),
    Legacy(BTreeMap<String, Option<String>>),
}

#[derive(Clone, Debug)]
struct CachedTrieNode {
    reference: EvidenceRef,
    leaves: BTreeMap<String, Option<String>>,
    children: BTreeMap<String, Arc<CachedTrieNode>>,
}

type CachedControlledState = (
    EvidenceRef,
    Arc<BTreeMap<String, Option<String>>>,
    Arc<CachedTrieNode>,
);

#[derive(Default)]
struct ControlledCache {
    latest: Option<CachedControlledState>,
}

pub(crate) struct MutationOwner {
    fence: AsyncMutex<()>,
    journal: Arc<dyn Journal>,
    session: String,
    controlled_cache: Mutex<ControlledCache>,
}

impl MutationOwner {
    pub(crate) fn new(journal: Arc<dyn Journal>, session: String) -> Self {
        Self {
            fence: AsyncMutex::new(()),
            journal,
            session,
            controlled_cache: Mutex::new(ControlledCache::default()),
        }
    }

    pub(crate) fn supports_mutations(&self) -> bool {
        self.journal.supports_mutations()
    }

    pub(crate) fn journal(&self) -> &Arc<dyn Journal> {
        &self.journal
    }

    pub(crate) fn session(&self) -> &str {
        &self.session
    }

    pub(crate) async fn lock_ledger(&self) -> Result<MutationLedgerGuard<'_>, Error> {
        if !self.journal.supports_mutations() {
            return Err(Error::config(
                "Journal does not support durable mutation ledgers",
            ));
        }
        let gate = self.fence.lock().await;
        let ledger = self
            .journal
            .load_mutation_ledger(&self.session)
            .await?
            .unwrap_or_else(|| MutationLedger::new(&self.session));
        Ok(MutationLedgerGuard {
            _gate: gate,
            owner: self,
            ledger,
            dirty: false,
        })
    }

    pub(crate) async fn init_seed(&self) -> Result<String, Error> {
        let mut guard = self.lock_ledger().await?;
        if let Some(seed) = guard.ledger().seed.clone() {
            return Ok(seed);
        }
        let mut hasher = Sha256::new();
        hasher.update(b"microcrab.mutation.seed.v1\0");
        hasher.update(self.session.as_bytes());
        hasher.update(uuid::Uuid::new_v4().as_bytes());
        hasher.update(uuid::Uuid::new_v4().as_bytes());
        let seed = format!("{:x}", hasher.finalize());
        guard.ledger_mut().seed = Some(seed.clone());
        guard.commit().await?;
        Ok(seed)
    }

    pub(crate) async fn read_seed(&self) -> Result<Option<String>, Error> {
        let guard = self.lock_ledger().await?;
        Ok(guard.ledger().seed.clone())
    }

    async fn load_trie_node(&self, reference: &EvidenceRef) -> Result<Arc<CachedTrieNode>, Error> {
        reference.validate()?;
        let bytes = self
            .journal
            .get_evidence(&self.session, &reference.sha256)
            .await?;
        if bytes.len() as u64 != reference.length {
            return Err(Error::protocol("controlled state snapshot length mismatch"));
        }
        match serde_json::from_slice::<ControlledBlob>(&bytes)? {
            ControlledBlob::Trie(node) => {
                if node.version != 1 {
                    return Err(Error::config("unsupported controlled state trie version"));
                }
                validate_controlled_state(&node.leaves)?;
                let mut children = BTreeMap::new();
                for (nibble, child_ref) in node.children {
                    if nibble.len() != 1
                        || !matches!(nibble.as_bytes()[0], b'0'..=b'9' | b'a'..=b'f')
                    {
                        return Err(Error::config("invalid controlled state trie branch key"));
                    }
                    let child = Box::pin(self.load_trie_node(&child_ref)).await?;
                    children.insert(nibble, child);
                }
                Ok(Arc::new(CachedTrieNode {
                    reference: reference.clone(),
                    leaves: node.leaves,
                    children,
                }))
            }
            ControlledBlob::Legacy(map) => {
                validate_controlled_state(&map)?;
                Ok(Arc::new(CachedTrieNode {
                    reference: reference.clone(),
                    leaves: map,
                    children: BTreeMap::new(),
                }))
            }
        }
    }

    pub(crate) async fn read_controlled_state(
        &self,
        state_ref: Option<&EvidenceRef>,
    ) -> Result<BTreeMap<String, Option<String>>, Error> {
        let Some(reference) = state_ref else {
            return Ok(BTreeMap::new());
        };
        if let Some((cached_ref, cached_map, _)) = &self
            .controlled_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .latest
            && cached_ref == reference
        {
            return Ok(cached_map.as_ref().clone());
        }
        let root = self.load_trie_node(reference).await?;
        let mut map = BTreeMap::new();
        collect_trie_entries(&root, &mut map);
        *self
            .controlled_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = ControlledCache {
            latest: Some((reference.clone(), Arc::new(map.clone()), root)),
        };
        Ok(map)
    }

    pub(crate) async fn write_controlled_state_delta(
        &self,
        base_ref: Option<&EvidenceRef>,
        updates: &[(String, Option<String>)],
        full_map: &BTreeMap<String, Option<String>>,
    ) -> Result<EvidenceRef, Error> {
        let base_root = match base_ref {
            None => None,
            Some(reference) => {
                let cached = self
                    .controlled_cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .latest
                    .as_ref()
                    .filter(|(r, _, _)| r == reference)
                    .map(|(_, _, node)| node.clone());
                match cached {
                    Some(node) => Some(node),
                    None => Some(self.load_trie_node(reference).await?),
                }
            }
        };
        let next_root = match base_root {
            Some(root) if !updates.is_empty() || root.leaves.contains_key(TRIE_VERSION_KEY) => {
                self.update_trie_node(Some(&root), updates, 0).await?
            }
            Some(root) if updates.is_empty() && !root.children.is_empty() => root,
            Some(root) => {
                let mut flat: Vec<(String, Option<String>)> = root
                    .leaves
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                for (k, v) in updates {
                    flat.push((k.clone(), v.clone()));
                }
                self.update_trie_node(None, &flat, 0).await?
            }
            None => {
                let all: Vec<(String, Option<String>)> = if updates.is_empty() {
                    full_map
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect()
                } else {
                    updates.to_vec()
                };
                self.update_trie_node(None, &all, 0).await?
            }
        };
        let reference = next_root.reference.clone();
        *self
            .controlled_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = ControlledCache {
            latest: Some((reference.clone(), Arc::new(full_map.clone()), next_root)),
        };
        Ok(reference)
    }

    #[cfg(test)]
    pub(crate) async fn write_controlled_state(
        &self,
        map: &BTreeMap<String, Option<String>>,
    ) -> Result<EvidenceRef, Error> {
        validate_controlled_state(map)?;
        let entries: Vec<(String, Option<String>)> =
            map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        let root = self.update_trie_node(None, &entries, 0).await?;
        let reference = root.reference.clone();
        *self
            .controlled_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = ControlledCache {
            latest: Some((reference.clone(), Arc::new(map.clone()), root)),
        };
        Ok(reference)
    }

    async fn store_trie_node(
        &self,
        leaves: BTreeMap<String, Option<String>>,
        children: BTreeMap<String, Arc<CachedTrieNode>>,
    ) -> Result<Arc<CachedTrieNode>, Error> {
        let child_refs = children
            .iter()
            .map(|(k, v)| (k.clone(), v.reference.clone()))
            .collect();
        let wire = ControlledTrieNode {
            version: 1,
            leaves: leaves.clone(),
            children: child_refs,
        };
        let bytes = serde_json::to_vec(&wire)?;
        crate::budget::check(
            crate::budget::LimitKind::RecoveryBytes,
            bytes.len(),
            MAX_EVIDENCE_BLOB_BYTES,
        )?;
        let reference = self.journal.put_evidence(&self.session, bytes).await?;
        Ok(Arc::new(CachedTrieNode {
            reference,
            leaves,
            children,
        }))
    }

    fn update_trie_node<'a>(
        &'a self,
        node: Option<&'a CachedTrieNode>,
        updates: &'a [(String, Option<String>)],
        depth: usize,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Arc<CachedTrieNode>, Error>> + Send + 'a>,
    > {
        Box::pin(async move {
            let mut leaves = node.map(|n| n.leaves.clone()).unwrap_or_default();
            let mut children = node.map(|n| n.children.clone()).unwrap_or_default();
            if children.is_empty() {
                for (path, version) in updates {
                    leaves.insert(path.clone(), version.clone());
                }
                if leaves.len() <= TRIE_LEAF_BUCKET_MAX || depth >= TRIE_MAX_DEPTH {
                    return self.store_trie_node(leaves, children).await;
                }
                let mut grouped: BTreeMap<String, Vec<(String, Option<String>)>> = BTreeMap::new();
                for (path, version) in leaves {
                    let nibble = path_nibble(&path, depth);
                    grouped.entry(nibble).or_default().push((path, version));
                }
                for (nibble, bucket) in grouped {
                    let child = self.update_trie_node(None, &bucket, depth + 1).await?;
                    children.insert(nibble, child);
                }
                return self.store_trie_node(BTreeMap::new(), children).await;
            }
            // Internal branch node: route residual leaves + incoming updates down matching nibbles.
            let mut by_nibble: BTreeMap<String, Vec<(String, Option<String>)>> = BTreeMap::new();
            for (path, version) in std::mem::take(&mut leaves) {
                let nibble = path_nibble(&path, depth);
                by_nibble.entry(nibble).or_default().push((path, version));
            }
            for (path, version) in updates {
                let nibble = path_nibble(path, depth);
                by_nibble
                    .entry(nibble)
                    .or_default()
                    .push((path.clone(), version.clone()));
            }
            for (nibble, batch) in by_nibble {
                let existing = children.get(&nibble).map(Arc::as_ref);
                let updated = self.update_trie_node(existing, &batch, depth + 1).await?;
                children.insert(nibble, updated);
            }
            self.store_trie_node(BTreeMap::new(), children).await
        })
    }
}

fn path_nibble(path: &str, depth: usize) -> String {
    let digest = Sha256::digest(path.as_bytes());
    let byte = digest[depth / 2];
    let nibble = if depth.is_multiple_of(2) {
        byte >> 4
    } else {
        byte & 0x0f
    };
    format!("{nibble:x}")
}

fn collect_trie_entries(node: &CachedTrieNode, out: &mut BTreeMap<String, Option<String>>) {
    for (k, v) in &node.leaves {
        out.insert(k.clone(), v.clone());
    }
    for child in node.children.values() {
        collect_trie_entries(child, out);
    }
}

pub(crate) struct MutationLedgerGuard<'a> {
    _gate: AsyncMutexGuard<'a, ()>,
    owner: &'a MutationOwner,
    ledger: MutationLedger,
    dirty: bool,
}

impl MutationLedgerGuard<'_> {
    pub(crate) fn ledger(&self) -> &MutationLedger {
        &self.ledger
    }

    pub(crate) fn ledger_mut(&mut self) -> &mut MutationLedger {
        self.dirty = true;
        &mut self.ledger
    }

    pub(crate) async fn commit(&mut self) -> Result<(), Error> {
        if self.dirty {
            self.ledger.advance()?;
            self.owner
                .journal
                .commit_mutation_ledger(&self.owner.session, self.ledger.clone())
                .await?;
            self.dirty = false;
        }
        Ok(())
    }
}

fn validate_controlled_state(map: &BTreeMap<String, Option<String>>) -> Result<(), Error> {
    for (path, version) in map {
        if path.is_empty() || path.len() > 4096 || path.contains('\0') {
            return Err(Error::config("invalid controlled file path"));
        }
        if let Some(version) = version
            && !valid_sha256(version)
        {
            return Err(Error::config("invalid controlled file hash"));
        }
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub(crate) struct RegisteredIntent {
    pub(crate) paths: BTreeSet<String>,
    pub(crate) before_sha256: String,
    pub(crate) batch_before_root: Option<String>,
    pub(crate) evidence: Vec<EvidenceRef>,
}

#[derive(Clone, Debug)]
pub(crate) struct SubmittedCheckpoint {
    pub(crate) before_sha256: String,
    pub(crate) after_sha256: String,
    pub(crate) batch_before_root: Option<String>,
    pub(crate) batch_after_root: Option<String>,
    pub(crate) controlled_state_before: Option<EvidenceRef>,
    pub(crate) controlled_state_after: EvidenceRef,
    pub(crate) evidence: Vec<EvidenceRef>,
}

struct ScopeState {
    phase: Phase,
    invocation: MutationInvocation,
    component: String,
    host_authority: String,
    direction: Option<MutationDirection>,
    allowed_paths: Option<BTreeSet<String>>,
    allowed_evidence: Option<BTreeSet<String>>,
    base_controlled_state: BTreeMap<String, Option<String>>,
    base_controlled_state_ref: Option<EvidenceRef>,
    intent: Option<RegisteredIntent>,
    in_flight_persisted: bool,
    host_receipts: Vec<HostEffectReceipt>,
    checkpoint: Option<SubmittedCheckpoint>,
    next_sequence: u32,
}

#[derive(Clone)]
pub(crate) struct MutationScope {
    owner: Arc<MutationOwner>,
    host: Arc<dyn Host>,
    argument_bytes: usize,
    inner: Arc<Mutex<ScopeState>>,
}

impl MutationScope {
    #[expect(
        clippy::too_many_arguments,
        reason = "Invocation scope binds exact evidence and endpoint state"
    )]
    pub(crate) fn for_invoke(
        owner: Arc<MutationOwner>,
        host: Arc<dyn Host>,
        invocation: MutationInvocation,
        component: String,
        host_authority: String,
        base_controlled_state: BTreeMap<String, Option<String>>,
        base_controlled_state_ref: Option<EvidenceRef>,
        argument_bytes: usize,
    ) -> Self {
        Self {
            owner,
            host,
            argument_bytes,
            inner: Arc::new(Mutex::new(ScopeState {
                phase: Phase::Invoke,
                invocation,
                component,
                host_authority,
                direction: None,
                allowed_paths: None,
                allowed_evidence: None,
                base_controlled_state,
                base_controlled_state_ref,
                intent: None,
                in_flight_persisted: false,
                host_receipts: Vec::new(),
                checkpoint: None,
                next_sequence: 1,
            })),
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Travel scope binds exact invocation, direction, path/evidence allowlists, and endpoint state"
    )]
    pub(crate) fn for_travel(
        owner: Arc<MutationOwner>,
        host: Arc<dyn Host>,
        invocation: MutationInvocation,
        component: String,
        host_authority: String,
        direction: MutationDirection,
        allowed_paths: BTreeSet<String>,
        allowed_evidence: BTreeSet<String>,
        base_controlled_state: BTreeMap<String, Option<String>>,
        base_controlled_state_ref: Option<EvidenceRef>,
    ) -> Self {
        Self {
            owner,
            host,
            argument_bytes: 0,
            inner: Arc::new(Mutex::new(ScopeState {
                phase: Phase::Travel,
                invocation,
                component,
                host_authority,
                direction: Some(direction),
                allowed_paths: Some(allowed_paths),
                allowed_evidence: Some(allowed_evidence),
                base_controlled_state,
                base_controlled_state_ref,
                intent: None,
                in_flight_persisted: false,
                host_receipts: Vec::new(),
                checkpoint: None,
                next_sequence: 1,
            })),
        }
    }

    pub(crate) fn owner(&self) -> &Arc<MutationOwner> {
        &self.owner
    }

    pub(crate) fn is_travel(&self) -> bool {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).phase == Phase::Travel
    }

    pub(crate) fn invocation(&self) -> MutationInvocation {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .invocation
            .clone()
    }

    pub(crate) fn base_controlled_state(&self) -> BTreeMap<String, Option<String>> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .base_controlled_state
            .clone()
    }

    pub(crate) fn check_travel_path(&self, canonical_path: &str) -> Result<(), Error> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(allowed) = &guard.allowed_paths
            && !allowed.contains(canonical_path)
        {
            return Err(Error::denied(
                "travel operation path is outside recorded mutation scope",
            ));
        }
        Ok(())
    }

    pub(crate) fn check_read_evidence(&self, sha256: &str) -> Result<(), Error> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(allowed) = &guard.allowed_evidence
            && !allowed.contains(sha256)
        {
            return Err(Error::denied(
                "travel evidence digest is outside recorded mutation evidence",
            ));
        }
        Ok(())
    }

    pub(crate) fn check_write_permitted(&self, canonical_paths: &[String]) -> Result<(), Error> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(allowed) = &guard.allowed_paths {
            for path in canonical_paths {
                if !allowed.contains(path) {
                    return Err(Error::denied(
                        "travel write path is outside recorded mutation scope",
                    ));
                }
            }
        }
        let intent = guard.intent.as_ref().ok_or_else(|| {
            Error::denied("file mutation requires prior mutation::register_intent")
        })?;
        for path in canonical_paths {
            if !intent.paths.contains(path) {
                return Err(Error::denied(
                    "file mutation path was not declared in mutation::register_intent",
                ));
            }
        }
        Ok(())
    }

    pub(crate) async fn register_intent(
        &self,
        raw_paths: Vec<String>,
        before_sha256: String,
        batch_before_root: Option<String>,
        evidence: Vec<EvidenceRef>,
        cancel: &CancellationToken,
    ) -> Result<(), Error> {
        crate::budget::check(
            crate::LimitKind::ToolArguments,
            self.argument_bytes,
            MAX_MUTATION_TEXT_BYTES,
        )
        .map_err(|error| match error {
            Error::Limit(limit) => Error::Limit(
                limit
                    .with_label("mutation argument evidence bytes")
                    .before_effects(),
            ),
            error => error,
        })?;
        if raw_paths.is_empty() || raw_paths.len() > MAX_MUTATION_PATHS {
            return Err(Error::config("mutation intent requires 1..=64 paths"));
        }
        if !valid_sha256(&before_sha256) {
            return Err(Error::config(
                "mutation intent before_sha256 must be 64-hex",
            ));
        }
        if let Some(root) = &batch_before_root
            && !valid_sha256(root)
        {
            return Err(Error::config(
                "mutation intent batch_before_root must be 64-hex",
            ));
        }
        crate::budget::check(
            crate::budget::LimitKind::CachePoints,
            evidence.len(),
            MAX_MUTATION_EVIDENCE_REFS,
        )?;
        for reference in &evidence {
            reference.validate()?;
        }

        let (invocation, component, host_authority, direction, allowed_paths, allowed_evidence) = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if guard.intent.is_some() {
                return Err(Error::config(
                    "mutation intent already registered for this call",
                ));
            }
            (
                guard.invocation.clone(),
                guard.component.clone(),
                guard.host_authority.clone(),
                guard.direction,
                guard.allowed_paths.clone(),
                guard.allowed_evidence.clone(),
            )
        };

        if let Some(allowed) = &allowed_evidence {
            for reference in &evidence {
                if !allowed.contains(&reference.sha256) {
                    return Err(Error::denied(
                        "travel intent evidence is outside recorded mutation evidence",
                    ));
                }
            }
        }
        self.owner
            .journal()
            .verify_evidence(self.owner.session(), &evidence)
            .await?;

        let op = OpContext {
            trace_id: invocation.call_id.clone(),
            principal: self.owner.session().to_owned(),
            cancel: cancel.clone(),
            deadline: None,
        };
        let mut normalized = BTreeSet::new();
        for raw in raw_paths {
            if raw.is_empty() || raw.len() > 4096 || raw.contains('\0') {
                return Err(Error::config("invalid mutation intent path"));
            }
            let path = ResourceApi::normalize_resource(self.host.as_ref(), &op, PathBuf::from(raw))
                .await
                .map_err(Error::from_host_error)?;
            if let Some(allowed) = &allowed_paths
                && !allowed.contains(&path)
            {
                return Err(Error::denied(
                    "travel intent path is outside recorded mutation scope",
                ));
            }
            normalized.insert(path);
        }
        let affected_paths: Vec<String> = normalized.iter().cloned().collect();
        let pending = PendingMutation {
            invocation,
            component,
            host_authority,
            direction,
            affected_paths,
            before_sha256: before_sha256.clone(),
            batch_before_root: batch_before_root.clone(),
            evidence: evidence.clone(),
            receipts: Vec::new(),
            status: PendingMutationStatus::Intent,
        };
        pending.validate()?;

        {
            let mut ledger_guard = self.owner.lock_ledger().await?;
            if let Some(existing) = &ledger_guard.ledger().in_flight
                && matches!(existing.status, PendingMutationStatus::Ambiguous { .. })
            {
                return Err(Error::config(
                    "mutation ledger has an unreconciled ambiguous effect",
                ));
            }
            ledger_guard.ledger_mut().in_flight = Some(pending);
            ledger_guard.commit().await?;
        }

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.intent = Some(RegisteredIntent {
            paths: normalized,
            before_sha256,
            batch_before_root,
            evidence,
        });
        guard.in_flight_persisted = true;
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Host receipt captures exact operation outcome flags and optional diagnostic"
    )]
    pub(crate) async fn record_host_receipt(
        &self,
        kind: &str,
        paths: Vec<String>,
        status: HostEffectStatus,
        version: Option<String>,
        bytes: u64,
        source_removed: bool,
        destination_written: bool,
        diagnostic: Option<String>,
    ) -> Result<(), Error> {
        let receipts_snapshot = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let sequence = guard.next_sequence;
            guard.next_sequence = guard.next_sequence.saturating_add(1);
            let receipt = HostEffectReceipt {
                sequence,
                kind: kind.to_owned(),
                paths,
                status,
                version,
                bytes,
                source_removed,
                destination_written,
                diagnostic,
            };
            receipt.validate()?;
            guard.host_receipts.push(receipt);
            guard.host_receipts.clone()
        };

        let mut ledger_guard = self.owner.lock_ledger().await?;
        if let Some(in_flight) = ledger_guard.ledger_mut().in_flight.as_mut() {
            in_flight.receipts = receipts_snapshot;
            if matches!(status, HostEffectStatus::Uncertain) {
                in_flight.status = PendingMutationStatus::Ambiguous {
                    reason: "Host mutation outcome was uncertain".into(),
                };
            } else if matches!(
                status,
                HostEffectStatus::Committed | HostEffectStatus::PartialMove
            ) {
                in_flight.status = PendingMutationStatus::Writing;
            }
            ledger_guard.commit().await?;
        }
        Ok(())
    }

    pub(crate) async fn submit_checkpoint(
        &self,
        before_sha256: String,
        after_sha256: String,
        batch_before_root: Option<String>,
        batch_after_root: Option<String>,
        controlled_updates: BTreeMap<String, Option<String>>,
        evidence: Vec<EvidenceRef>,
    ) -> Result<(), Error> {
        if !valid_sha256(&before_sha256) || !valid_sha256(&after_sha256) {
            return Err(Error::config("checkpoint hashes must be 64-hex"));
        }
        if let Some(root) = &batch_before_root
            && !valid_sha256(root)
        {
            return Err(Error::config("checkpoint batch_before_root must be 64-hex"));
        }
        if let Some(root) = &batch_after_root
            && !valid_sha256(root)
        {
            return Err(Error::config("checkpoint batch_after_root must be 64-hex"));
        }
        crate::budget::check(
            crate::budget::LimitKind::CachePoints,
            evidence.len(),
            MAX_MUTATION_EVIDENCE_REFS,
        )?;
        for reference in &evidence {
            reference.validate()?;
        }

        let (mut next_state, base_ref, intent_paths, allowed_paths, allowed_evidence) = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let intent = guard.intent.as_ref().ok_or_else(|| {
                Error::denied("submit_checkpoint requires prior mutation::register_intent")
            })?;
            if intent.before_sha256 != before_sha256
                || intent.batch_before_root != batch_before_root
            {
                return Err(Error::config(
                    "submit_checkpoint before hashes differ from registered intent",
                ));
            }
            if guard.checkpoint.is_some() {
                return Err(Error::config("checkpoint already submitted for this call"));
            }
            (
                guard.base_controlled_state.clone(),
                guard.base_controlled_state_ref.clone(),
                intent.paths.clone(),
                guard.allowed_paths.clone(),
                guard.allowed_evidence.clone(),
            )
        };

        if let Some(allowed) = &allowed_evidence {
            for reference in &evidence {
                if !allowed.contains(&reference.sha256) {
                    return Err(Error::denied(
                        "travel checkpoint evidence is outside recorded mutation evidence",
                    ));
                }
            }
        }
        self.owner
            .journal()
            .verify_evidence(self.owner.session(), &evidence)
            .await?;

        let mut delta = Vec::with_capacity(controlled_updates.len());
        for (path, version) in controlled_updates {
            if path.is_empty() || path.len() > 4096 || path.contains('\0') {
                return Err(Error::config("invalid controlled update path"));
            }
            if !intent_paths.contains(&path) {
                return Err(Error::denied(
                    "controlled update path was not declared in mutation::register_intent",
                ));
            }
            if let Some(allowed) = &allowed_paths
                && !allowed.contains(&path)
            {
                return Err(Error::denied(
                    "travel controlled update path is outside recorded mutation scope",
                ));
            }
            if let Some(version) = &version
                && !valid_sha256(version)
            {
                return Err(Error::config("invalid controlled update version hash"));
            }
            next_state.insert(path.clone(), version.clone());
            delta.push((path, version));
        }

        let controlled_state_after = self
            .owner
            .write_controlled_state_delta(base_ref.as_ref(), &delta, &next_state)
            .await?;
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.checkpoint = Some(SubmittedCheckpoint {
            before_sha256,
            after_sha256,
            batch_before_root,
            batch_after_root,
            controlled_state_before: base_ref,
            controlled_state_after,
            evidence,
        });
        Ok(())
    }

    pub(crate) fn take_travel_outcome(
        &self,
    ) -> (
        Option<RegisteredIntent>,
        Option<SubmittedCheckpoint>,
        Vec<HostEffectReceipt>,
        bool,
    ) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        (
            guard.intent.take(),
            guard.checkpoint.take(),
            std::mem::take(&mut guard.host_receipts),
            guard.in_flight_persisted,
        )
    }

    pub(crate) async fn finish_invoke(
        &self,
        guest_returned_cleanly: bool,
        arguments_json: String,
        result_json: String,
    ) -> Result<Option<AgentMutationRecord>, Error> {
        let (
            invocation,
            component,
            host_authority,
            intent,
            checkpoint,
            host_receipts,
            in_flight_persisted,
        ) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            (
                guard.invocation.clone(),
                guard.component.clone(),
                guard.host_authority.clone(),
                guard.intent.take(),
                guard.checkpoint.take(),
                std::mem::take(&mut guard.host_receipts),
                guard.in_flight_persisted,
            )
        };

        let has_uncertain_receipt = host_receipts
            .iter()
            .any(|receipt| matches!(receipt.status, HostEffectStatus::Uncertain));
        let has_admitted_effect = host_receipts.iter().any(|receipt| {
            matches!(
                receipt.status,
                HostEffectStatus::Committed
                    | HostEffectStatus::PartialMove
                    | HostEffectStatus::Uncertain
            )
        });

        let has_checkpoint = checkpoint.is_some();
        let result_limit = if guest_returned_cleanly
            && !has_uncertain_receipt
            && intent.is_some()
            && has_checkpoint
        {
            crate::budget::check(
                crate::LimitKind::ToolOutput,
                result_json.len(),
                MAX_MUTATION_TEXT_BYTES,
            )
            .err()
            .map(|error| {
                let error = match error {
                    Error::Limit(limit) => {
                        Error::Limit(limit.with_label("mutation result evidence bytes"))
                    }
                    error => error,
                };
                let committed = host_receipts
                    .iter()
                    .any(|receipt| matches!(receipt.status, HostEffectStatus::Committed));
                super::framed::output_error(error, committed)
            })
        } else {
            None
        };
        let mut ledger_guard = self.owner.lock_ledger().await?;
        if guest_returned_cleanly
            && !has_uncertain_receipt
            && result_limit.is_none()
            && let (Some(intent), Some(cp)) = (intent, checkpoint)
        {
            let mut evidence = intent.evidence;
            for item in cp.evidence {
                if !evidence.contains(&item) {
                    evidence.push(item);
                }
            }
            let record = AgentMutationRecord {
                version: 1,
                invocation,
                component,
                host_authority,
                affected_paths: intent.paths.into_iter().collect(),
                arguments_json,
                result_json,
                before_sha256: cp.before_sha256,
                after_sha256: cp.after_sha256,
                batch_before_root: cp.batch_before_root,
                batch_after_root: cp.batch_after_root,
                controlled_state_before: cp.controlled_state_before,
                controlled_state_after: Some(cp.controlled_state_after.clone()),
                evidence,
                receipts: host_receipts,
            };
            record.validate()?;
            let ledger = ledger_guard.ledger_mut();
            ledger.in_flight = None;
            ledger.controlled_state_ref = Some(cp.controlled_state_after);
            ledger.settled_buffer.push(record.clone());
            ledger_guard.commit().await?;
            return Ok(Some(record));
        }

        if has_admitted_effect {
            let ledger = ledger_guard.ledger_mut();
            if let Some(in_flight) = ledger.in_flight.as_mut() {
                in_flight.receipts = host_receipts;
                in_flight.status = PendingMutationStatus::Ambiguous {
                    reason: if has_uncertain_receipt {
                        "Host file effect had an uncertain outcome"
                    } else if result_limit.is_some() {
                        "mutation result exceeded the evidence text limit after a Host file effect"
                    } else if has_checkpoint {
                        "tool output did not settle with the submitted mutation checkpoint"
                    } else {
                        "tool exited after Host file effect without submitting mutation checkpoint"
                    }
                    .into(),
                };
            }
            ledger_guard.commit().await?;
            return result_limit.map_or(Ok(None), Err);
        }

        if in_flight_persisted {
            let clear = ledger_guard
                .ledger()
                .in_flight
                .as_ref()
                .is_some_and(|pending| {
                    !matches!(pending.status, PendingMutationStatus::Ambiguous { .. })
                });
            if clear {
                ledger_guard.ledger_mut().in_flight = None;
                ledger_guard.commit().await?;
            }
        }
        result_limit.map_or(Ok(None), Err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingJournal {
        puts: AtomicUsize,
        blobs: Mutex<BTreeMap<String, Vec<u8>>>,
    }

    #[async_trait]
    impl Journal for CountingJournal {
        fn supports_mutations(&self) -> bool {
            true
        }
        async fn put_evidence(&self, _session: &str, data: Vec<u8>) -> Result<EvidenceRef, Error> {
            self.puts.fetch_add(1, Ordering::Relaxed);
            let sha256 = format!("{:x}", Sha256::digest(&data));
            let size = data.len() as u64;
            self.blobs.lock().unwrap().insert(sha256.clone(), data);
            Ok(EvidenceRef {
                sha256,
                length: size,
            })
        }
        async fn get_evidence(&self, _session: &str, sha256: &str) -> Result<Vec<u8>, Error> {
            self.blobs
                .lock()
                .unwrap()
                .get(sha256)
                .cloned()
                .ok_or_else(|| Error::config("missing evidence blob"))
        }
        async fn commit(&self, _recover: crate::Recover) -> Result<(), Error> {
            unreachable!()
        }
    }

    #[tokio::test]
    async fn controlled_paths_cross_4096_with_sparse_trie_delta_writes() {
        let journal = Arc::new(CountingJournal {
            puts: AtomicUsize::new(0),
            blobs: Mutex::new(BTreeMap::new()),
        });
        let owner = MutationOwner::new(journal.clone(), "session".into());
        let mut full = BTreeMap::new();
        for i in 0..4_200usize {
            full.insert(format!("src/module_{i}/file.rs"), Some(format!("{i:064x}")));
        }
        let root_ref = owner.write_controlled_state(&full).await.unwrap();
        assert_eq!(
            owner
                .read_controlled_state(Some(&root_ref))
                .await
                .unwrap()
                .len(),
            4_200
        );

        let before_delta_puts = journal.puts.load(Ordering::Relaxed);
        let delta = vec![("src/module_4200/file.rs".to_owned(), Some("f".repeat(64)))];
        full.insert("src/module_4200/file.rs".to_owned(), Some("f".repeat(64)));
        let next_ref = owner
            .write_controlled_state_delta(Some(&root_ref), &delta, &full)
            .await
            .unwrap();
        let delta_puts = journal.puts.load(Ordering::Relaxed) - before_delta_puts;
        assert!(
            delta_puts <= TRIE_MAX_DEPTH + 2,
            "expected O(depth) sparse trie writes, got {delta_puts}"
        );
        assert_eq!(
            owner
                .read_controlled_state(Some(&next_ref))
                .await
                .unwrap()
                .len(),
            4_201
        );
    }
}
