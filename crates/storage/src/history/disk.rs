//! Immutable SHA256 checkpoint files and an atomically selected HEAD. Each
//! blocking operation owns the mutex and exclusive file lock until publication
//! settles, even when its async caller is cancelled. Only selected nodes load.
use super::ancestry::{BYTE_BUDGET, Cache, Scopes, VerifiedNode, cache_failure};
use super::incremental::{
    self, Checkpoint, InputBoundary, UndoBaseline, navigation_metadata, verify_node_metadata,
};
use super::{
    CreatorEnvelope, HISTORY_VERSION, History, JournalCursor, JournalOptions, RestorePoint,
    RestoreTarget, Travel, TravelCommit, canonical_bytes, content_hash, valid_hash,
};
use microcrab_session::Error;
use microcrab_session::runtime::journal::{
    AgentMutationRecord, EvidenceRef, MAX_EVIDENCE_BLOB_BYTES, MutationLedger,
    PendingMutation, PendingTravelCommit, TravelFailureRecord,
};
use microcrab_session::state::communication::inbox::{
    AcceptedCarrier, DeliveryStatus, OperationReceipt,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use crate::wal::Replay;
use std::{
    fs::{self, File, OpenOptions, TryLockError},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
};
#[derive(Clone)]
pub struct FileJournal {
    state: Arc<Mutex<Disk>>,
}
struct Disk {
    root: PathBuf,
    lock: Option<File>,
    manifest: Manifest,
    options: JournalOptions,
    writable: bool,
    #[cfg(unix)]
    ancestry_incarnation: [(u64, u64); 3],
    /// The selected parent assembled and verified under this writer lock.
    /// Its header and referenced payload are rechecked before append.
    parent: Option<RestorePoint>,
    reserved_evidence: u64,
    ancestry_index: Option<FileAncestryIndex>,
    cached_inbox: Option<(super::communication::StoredInbox, HashMap<String, usize>)>,
    cached_file_versions: Option<super::file_versions::FileVersions>,
    cached_mutation_ledger: Option<MutationLedger>,
}
/// Redo is an immutable linked stack so HEAD publication stays constant-sized.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    head: Option<JournalCursor>,
    redo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_travel: Option<TravelCommit>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RedoNode {
    version: u32,
    kind: String,
    checkpoint_id: String,
    next: Option<String>,
}
fn invalid(message: &str) -> Error {
    io::Error::new(io::ErrorKind::InvalidData, message).into()
}
fn conflict() -> Error {
    Error::Protocol("journal cursor conflict".into())
}
fn missing() -> Error {
    Error::config("journal target does not exist")
}
const FILE_VERSIONS: &str = "file-versions.json";
const MUTATION_LEDGER: &str = "mutation-ledger.json";

fn published_cursor(directory: &Path) -> Result<Option<(PathBuf, JournalCursor)>, Error> {
    let directory = directory.canonicalize()?;
    let root = directory.join("journal");
    if !root.try_exists()? {
        return Ok(None);
    }
    let actual = root.canonicalize()?;
    if actual.parent() != Some(directory.as_path()) {
        return Err(invalid("journal inspection escapes session directory"));
    }
    let path = actual.join("manifest.json");
    if !path.try_exists()? {
        return Ok(None);
    }
    let kind = fs::symlink_metadata(&path)?.file_type();
    if !kind.is_file() || kind.is_symlink() {
        return Err(invalid("journal head is not an ordinary file"));
    }
    let manifest: Manifest = read_record_json(&path)?;
    if manifest.version != HISTORY_VERSION {
        return Err(invalid("journal manifest version mismatch"));
    }
    let Some(cursor) = manifest.head else { return Ok(None); };
    valid_hash(&cursor.checkpoint_id)?;
    Ok(Some((actual, cursor)))
}

impl FileJournal {
    pub(super) async fn last_travel(&self) -> Result<Option<TravelCommit>, Error> {
        self.run(|disk| {
            disk.ensure_open()?;
            Ok(disk.manifest.last_travel.clone())
        })
        .await
    }

    pub(super) async fn commit_travel(
        &self,
        witness: TravelCommit,
    ) -> Result<JournalCursor, Error> {
        self.run(move |disk| {
            disk.parent = None;
            witness.validate(&witness.target.session_id)?;
            disk.move_head(
                witness.expected.clone(),
                witness.target.clone(),
                witness.travel.clone(),
                Some(witness),
            )
        })
        .await
    }

    /// Read the atomically published travel witness without loading checkpoint bodies.
    pub async fn inspect_last_travel(
        session_dir: impl AsRef<Path>,
        session: String,
    ) -> Result<Option<TravelCommit>, Error> {
        let directory = session_dir.as_ref().to_owned();
        tokio::task::spawn_blocking(move || {
            if !directory.try_exists()? {
                return Ok(None);
            }
            let directory = directory.canonicalize()?;
            let root = directory.join("journal");
            if !root.try_exists()? {
                return Ok(None);
            }
            let actual = root.canonicalize()?;
            if actual.parent() != Some(directory.as_path()) {
                return Err(invalid("journal inspection escapes session directory"));
            }
            let path = actual.join("manifest.json");
            if !path.try_exists()? {
                return Ok(None);
            }
            ancestry_file_metadata(&path)?;
            let manifest: Manifest = read_record_json(&path)?;
            if manifest.version != HISTORY_VERSION {
                return Err(invalid("journal manifest version mismatch"));
            }
            if let Some(witness) = &manifest.last_travel {
                if manifest.head.as_ref().map(|head| head.session_id.as_str())
                    != Some(session.as_str())
                {
                    return Err(conflict());
                }
                witness.validate(&session)?;
            }
            Ok(manifest.last_travel)
        })
        .await
        .map_err(|_| invalid("journal travel witness inspection worker failed"))?
    }

    pub(super) async fn navigation_target(
        &self,
        expected: JournalCursor,
        via: Travel,
    ) -> Result<Option<String>, Error> {
        self.run(move |disk| {
            disk.check(&Some(expected.clone()))?;
            let node = |id: &str| {
                valid_hash(id)?;
                let bytes = read_node_bytes(&disk.root.join("nodes"), id, usize::MAX)?;
                let (metadata, boundary) = navigation_metadata(&bytes, id, &expected.session_id)?;
                Ok((metadata.parent, boundary))
            };
            if via == Travel::Undo {
                return super::undo_boundary(&expected.checkpoint_id, node);
            }
            if disk.manifest.redo.is_none() {
                return Ok(None);
            }
            let id = disk.redo_node()?.checkpoint_id;
            node(&id)?;
            Ok(Some(id))
        })
        .await
    }

    pub(super) async fn input_boundary(
        &self,
        session: String,
        id: String,
        source: UndoBaseline,
        budget: usize,
    ) -> Result<(InputBoundary, usize), Error> {
        self.run(move |disk| {
            disk.ensure_open()?;
            valid_hash(&id)?;
            let bytes = read_node_bytes(&disk.root.join("nodes"), &id, budget)?;
            let read = bytes.len();
            let boundary = Checkpoint::decode(&bytes, &id, &session)?.input_boundary(&source)?;
            Ok((boundary, read))
        })
        .await
    }

    pub(super) async fn file_versions(
        &self,
    ) -> Result<Option<super::file_versions::FileVersions>, Error> {
        self.run(|disk| disk.file_versions()).await
    }
    pub(super) async fn store_file_versions(
        &self,
        session: String,
        next: super::file_versions::FileVersions,
    ) -> Result<(), Error> {
        self.run(move |disk| {
            disk.ensure_writable()?;
            let previous = disk.file_versions()?;
            let wal_path = disk.root.join(FILE_VERSIONS_WAL);
            if let Some(prev) = previous.as_ref()
                && let Some(changed) = next.check_incremental_successor(&session, prev)?
            {
                if next.header() == prev.header() && changed.is_empty() {
                    return Ok(());
                }
                let frame = FileVersionsWalFrame::Delta {
                    header: next.header(),
                    changed,
                };
                if let Err(error) = append_wal_frame(&wal_path, &frame) {
                    disk.writable = false;
                    return Err(error);
                }
                disk.cached_file_versions = Some(next);
                return Ok(());
            }
            if next.check_successor(&session, previous.as_ref())? {
                if let Err(error) = append_wal_frame(&wal_path, &FileVersionsWalFrame::Full(next.clone())) {
                    disk.writable = false;
                    return Err(error);
                }
                disk.cached_file_versions = Some(next);
            }
            Ok(())
        })
        .await
    }
    pub(super) async fn commit_with_mutations(
        &self,
        expected: Option<JournalCursor>,
        checkpoint: CreatorEnvelope,
        mutations: Vec<AgentMutationRecord>,
    ) -> Result<JournalCursor, Error> {
        self.run(move |disk| disk.commit_with_mutations(expected, checkpoint, mutations))
            .await
    }
    pub(super) async fn mutation_ledger(&self) -> Result<Option<MutationLedger>, Error> {
        self.run(|disk| disk.mutation_ledger()).await
    }
    pub(super) async fn store_mutation_ledger(
        &self,
        session: String,
        next: MutationLedger,
    ) -> Result<(), Error> {
        self.run(move |disk| {
            disk.ensure_writable()?;
            let prior = disk.mutation_ledger()?;
            let wal_path = disk.root.join(MUTATION_LEDGER_WAL);
            if let Some(prev) = prior.as_ref()
                && next.revision == prev.revision.checked_add(1).unwrap_or(0)
                && next.version == 1
                && next.session == session
                && prev.irreversible_barriers.len() <= next.irreversible_barriers.len()
                && prev.seed.as_ref().is_none_or(|s| next.seed.as_ref() == Some(s))
                && next.settled_buffer.len() <= 256
                && next.irreversible_barriers[..prev.irreversible_barriers.len()]
                    == prev.irreversible_barriers[..]
            {
                let added_barriers =
                    next.irreversible_barriers[prev.irreversible_barriers.len()..].to_vec();
                for barrier in &added_barriers {
                    valid_hash(barrier)?;
                }
                if let Some(seed) = &next.seed {
                    valid_hash(seed)?;
                }
                if let Some(state_ref) = &next.controlled_state_ref {
                    state_ref.validate()?;
                }
                if let Some(in_flight) = &next.in_flight {
                    in_flight.validate()?;
                }
                for record in &next.settled_buffer {
                    record.validate()?;
                }
                if let Some(failure) = &next.travel_failure {
                    failure.validate()?;
                }
                if let Some(last_travel) = &next.last_travel {
                    last_travel.validate()?;
                }
                let frame = MutationLedgerWalFrame::Update {
                    version: next.version,
                    session: next.session.clone(),
                    revision: next.revision,
                    seed: next.seed.clone(),
                    controlled_state_ref: next.controlled_state_ref.clone(),
                    in_flight: next.in_flight.clone(),
                    settled_buffer: next.settled_buffer.clone(),
                    travel_failure: next.travel_failure.clone(),
                    last_travel: next.last_travel.clone(),
                    added_barriers,
                };
                if let Err(error) = append_wal_frame(&wal_path, &frame) {
                    disk.writable = false;
                    return Err(error);
                }
                disk.cached_mutation_ledger = Some(next);
                return Ok(());
            }
            if next.check_successor(&session, prior.as_ref())? {
                if let Err(error) =
                    append_wal_frame(&wal_path, &MutationLedgerWalFrame::Full(next.clone()))
                {
                    disk.writable = false;
                    return Err(error);
                }
                disk.cached_mutation_ledger = Some(next);
            }
            Ok(())
        })
        .await
    }
    pub(super) async fn reserve_evidence(&self, bytes: u64) -> Result<(), Error> {
        self.run(move |disk| disk.reserve_evidence(bytes)).await
    }
    pub(super) async fn put_evidence(&self, data: Vec<u8>) -> Result<EvidenceRef, Error> {
        self.run(move |disk| disk.put_evidence(data)).await
    }
    pub(super) async fn get_evidence(&self, sha256: String) -> Result<Vec<u8>, Error> {
        self.run(move |disk| disk.get_evidence(&sha256)).await
    }
    pub(super) async fn verify_evidence(&self, refs: Vec<EvidenceRef>) -> Result<(), Error> {
        self.run(move |disk| {
            disk.ensure_open()?;
            for reference in &refs {
                reference.validate()?;
                let bytes = disk.get_evidence(&reference.sha256)?;
                if bytes.len() as u64 != reference.length {
                    return Err(Error::protocol("mutation evidence length mismatch"));
                }
            }
            Ok(())
        })
        .await
    }
    pub(super) async fn collect_mutations(
        &self,
        descendant_id: String,
        ancestor_id: String,
        session: String,
        barriers: BTreeSet<String>,
    ) -> Result<(Vec<AgentMutationRecord>, bool), Error> {
        self.run(move |disk| {
            disk.ensure_open()?;
            let nodes = disk.root.join("nodes");
            let blobs = disk.root.join("blobs");
            incremental::collect_mutations(
                &descendant_id,
                &ancestor_id,
                &session,
                usize::MAX,
                &barriers,
                |id, limit| read_node_bytes(&nodes, id, limit),
                |id, limit| read_blob_bytes(&blobs, id, limit),
            )
        })
        .await
    }
    pub(super) async fn crosses_barrier(
        &self,
        descendant_id: String,
        ancestor_id: String,
        session: String,
        barriers: BTreeSet<String>,
    ) -> Result<bool, Error> {
        if barriers.is_empty() || descendant_id == ancestor_id {
            return Ok(false);
        }
        self.run(move |disk| {
            disk.ensure_open()?;
            let nodes = disk.root.join("nodes");
            incremental::crosses_barrier_headers(
                &descendant_id,
                &ancestor_id,
                &session,
                usize::MAX,
                &barriers,
                |id, limit| read_node_bytes(&nodes, id, limit),
            )
        })
        .await
    }
    pub async fn inspect_travel_failure(
        session_dir: impl AsRef<Path>,
        session: String,
    ) -> Result<Option<TravelFailureRecord>, Error> {
        let directory = session_dir.as_ref().to_owned();
        tokio::task::spawn_blocking(move || {
            if !directory.try_exists()? {
                return Ok(None);
            }
            let directory = directory.canonicalize()?;
            let root = directory.join("journal");
            if !root.try_exists()? {
                return Ok(None);
            }
            let actual = root.canonicalize()?;
            if actual.parent() != Some(directory.as_path()) {
                return Err(invalid("journal inspection escapes session directory"));
            }
            let ledger = read_disk_mutation_ledger(&actual, &session)?
                .ok_or_else(|| Error::config("missing mutation ledger"))
                .ok();
            let Some(ledger) = ledger else {
                return Ok(None);
            };
            ledger.validate(&session)?;
            Ok(ledger.travel_failure)
        })
        .await
        .map_err(|_| invalid("journal travel failure inspection worker failed"))?
    }
    /// Read exact sidecar receipts without acquiring a writer or activating a Session.
    pub async fn inspect_communication(
        session_dir: impl AsRef<Path>,
        session_id: String,
        agent_id: microcrab_session::state::communication::AgentId,
    ) -> Result<Option<microcrab_session::state::communication::inbox::DurableInbox>, Error> {
        let directory = session_dir.as_ref().to_owned();
        let read_directory = directory.clone();
        let stored = tokio::task::spawn_blocking(move || {
            let directory = read_directory.canonicalize()?;
            let root = directory.join("journal");
            if !root.try_exists()? {
                return Ok(None);
            }
            let actual = root.canonicalize()?;
            if actual.parent() != Some(directory.as_path()) {
                return Err(invalid("communication journal escapes session directory"));
            }
            read_disk_inbox(&actual, Replay::Inspect)
        })
        .await
        .map_err(|_| invalid("communication inspection worker failed"))??;
        let Some(stored) = stored else {
            return Ok(None);
        };
        let head = Self::inspect_head(directory).await?;
        super::communication::reconcile_inspected(
            stored,
            &session_id,
            &agent_id,
            head.as_ref().map(|point| &point.checkpoint.recover),
        )
        .map(Some)
    }
    pub(super) async fn read_inbox(
        &self,
    ) -> Result<Option<super::communication::StoredInbox>, Error> {
        self.run(|disk| disk.read_inbox()).await
    }
    pub(super) async fn store_inbox(
        &self,
        inbox: super::communication::StoredInbox,
    ) -> Result<(), Error> {
        self.run(move |disk| {
            disk.ensure_writable()?;
            let previous = disk.read_inbox()?;
            let wal_path = disk.root.join(COMMUNICATION_WAL);
            if let Some(prev) = previous.as_ref()
                && let Some(delta) = compute_inbox_delta(prev, &inbox, disk.cached_inbox.as_ref().map(|(_, m)| m))?
            {
                if delta.is_none() {
                    return Ok(());
                }
                if let Some(frame) = delta {
                    if let Err(error) = append_wal_frame(&wal_path, &frame) {
                        disk.writable = false;
                        return Err(error);
                    }
                    let base = prev.inbox.receipts.len();
                    let (cached_prev, by_op) = disk.cached_inbox.as_mut().expect("primed by read_inbox");
                    for (idx, r) in inbox.inbox.receipts[base..].iter().enumerate() {
                        by_op.insert(r.receipt.operation_id.clone(), base + idx);
                    }
                    *cached_prev = inbox;
                    return Ok(());
                }
            }
            if inbox.check_next(previous.as_ref())? {
                if let Err(error) =
                    append_wal_frame(&wal_path, &InboxWalFrame::Full(inbox.clone()))
                {
                    disk.writable = false;
                    return Err(error);
                }
                let by_op = inbox
                    .inbox
                    .receipts
                    .iter()
                    .enumerate()
                    .map(|(i, r)| (r.receipt.operation_id.clone(), i))
                    .collect();
                disk.cached_inbox = Some((inbox, by_op));
            }
            Ok(())
        })
        .await
    }
    /// Read one atomically published immutable checkpoint without opening a writer,
    /// creating storage, taking its exclusive lock, or moving the selected head.
    pub async fn inspect_head(
        session_dir: impl AsRef<Path>,
    ) -> Result<Option<RestorePoint>, Error> {
        let directory = session_dir.as_ref().to_owned();
        tokio::task::spawn_blocking(move || {
            let Some((root, cursor)) = published_cursor(&directory)? else {
                return Ok(None);
            };
            let nodes = root.join("nodes").canonicalize()?;
            if nodes.parent() != Some(root.as_path()) {
                return Err(invalid("journal nodes escape session directory"));
            }
            let blobs = root.join("blobs");
            let point = incremental::restore(
                &cursor.checkpoint_id,
                &cursor.session_id,
                usize::MAX,
                |id, limit| read_node_bytes(&nodes, id, limit),
                |id, limit| read_blob_bytes(&blobs, id, limit),
            )?;
            if point.cursor != cursor {
                return Err(invalid(
                    "journal manifest does not match its published head",
                ));
            }
            Ok(Some(point))
        })
        .await
        .map_err(|_| invalid("journal inspection worker failed"))?
    }

    /// Read the published cursor for optimistic revalidation of an existing view.
    /// This reads only the manifest. Use `inspect_head` to verify and load its body.
    pub async fn inspect_cursor(session_dir: impl AsRef<Path>) -> Result<Option<JournalCursor>, Error> {
        let directory = session_dir.as_ref().to_owned();
        tokio::task::spawn_blocking(move || Ok(published_cursor(&directory)?.map(|(_, cursor)| cursor)))
            .await.map_err(|_| invalid("journal cursor inspection worker failed"))?
    }

    /// Verify immutable parents of a server-selected head without opening a writer.
    /// Missing, foreign, linked or over-budget ancestry rejects the whole result.
    pub async fn inspect_ancestry(
        session_dir: impl AsRef<Path>,
        session_id: String,
        head: String,
    ) -> Result<Vec<String>, Error> {
        Self::inspect_metadata(
            session_dir.as_ref().to_owned(),
            session_id,
            head,
            BYTE_BUDGET,
            |_| false,
        )
        .await
        .map(|nodes| nodes.into_iter().map(|node| node.id).collect())
    }

    /// Incrementally verify and persist unindexed ancestry metadata in bounded
    /// `BYTE_BUDGET` chunks so future `inspect_ancestry` calls read zero full bodies.
    pub async fn warm_ancestry(
        session_dir: impl AsRef<Path>,
        session_id: String,
        head: String,
    ) -> Result<usize, Error> {
        let directory = session_dir.as_ref().to_owned();
        tokio::task::spawn_blocking(move || {
            let key = ancestry_scope(&directory, &session_id)?;
            let journal_root = directory.canonicalize()?.join("journal");
            let mut index = load_file_ancestry_index(&journal_root, &session_id);
            let mut indexed_count = 0usize;
            let mut seen = std::collections::HashSet::new();
            let mut next = Some(head);
            while next.is_some() {
                let mut remaining = BYTE_BUDGET;
                let mut chunk_added = 0usize;
                while let Some(id) = next.clone() {
                    valid_hash(&id)?;
                    if !seen.insert(id.clone()) {
                        return Err(Error::protocol("journal ancestry cycle"));
                    }
                    let path = key.nodes.join(format!("{id}.json"));
                    let meta = ancestry_file_metadata(&path)?;
                    if let Some((indexed_len, node)) = index.nodes.get(&id)
                        && *indexed_len == meta.len()
                    {
                        next = node.parent.clone();
                        continue;
                    }
                    let size = usize::try_from(meta.len()).map_err(|_| {
                        Error::Limit("journal ancestry hydration byte budget exceeded".into())
                    })?;
                    if remaining.checked_sub(size).is_none() && chunk_added > 0 {
                        seen.remove(&id);
                        break;
                    }
                    remaining = remaining.saturating_sub(size);
                    let bytes = crate::record_frames::read(File::open(&path)?, size)?;
                    let node = verify_node_metadata(&bytes, &id, &session_id)?;
                    next = node.parent.clone();
                    let entry = (meta.len(), node);
                    index.nodes.insert(id.clone(), entry.clone());
                    let _ = append_ancestry_wal_entry(&journal_root, &session_id, &id, entry.0, &entry.1);
                    chunk_added += 1;
                    indexed_count += 1;
                }
                let _ = chunk_added;
                std::thread::yield_now();
            }
            Ok(indexed_count)
        })
        .await
        .map_err(|_| invalid("journal ancestry warm-up worker failed"))?
    }

    /// Read verified witnesses from the exact selected head back to its root.
    pub async fn inspect_request_heads(
        session_dir: impl AsRef<Path>,
        session_id: String,
        head: String,
    ) -> Result<Vec<(String, Option<String>)>, Error> {
        Self::inspect_metadata(
            session_dir.as_ref().to_owned(),
            session_id,
            head,
            BYTE_BUDGET,
            |_| false,
        )
        .await
        .map(|nodes| {
            nodes
                .into_iter()
                .map(|node| (node.id, node.request_head))
                .collect()
        })
    }

    pub(super) async fn inspect_metadata(
        directory: PathBuf,
        session_id: String,
        head: String,
        byte_budget: usize,
        stop: impl FnMut(&VerifiedNode) -> bool + Send + 'static,
    ) -> Result<Vec<VerifiedNode>, Error> {
        tokio::task::spawn_blocking(move || {
            inspect_metadata(&directory, &session_id, head, byte_budget, stop)
        })
        .await
        .map_err(|_| invalid("journal ancestry inspection worker failed"))?
    }

    pub(super) async fn request_metadata(
        &self,
        head: JournalCursor,
        stop: impl FnMut(&VerifiedNode) -> bool + Send + 'static,
    ) -> Result<Vec<VerifiedNode>, Error> {
        let session = head.session_id;
        let directory = self
            .run(move |disk| {
                disk.ensure_open()?;
                let directory = disk
                    .root
                    .parent()
                    .filter(|path| !path.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                let key = ancestry_scope(directory, &session)?;
                #[cfg(unix)]
                if key.incarnation != disk.ancestry_incarnation {
                    return Err(conflict());
                }
                Ok((directory.to_owned(), key))
            })
            .await?;
        let (directory, key) = directory;
        tokio::task::spawn_blocking(move || {
            inspect_scoped_metadata(&directory, key, head.checkpoint_id, BYTE_BUDGET, stop)
        })
        .await
        .map_err(|_| invalid("journal ancestry inspection worker failed"))?
    }

    pub async fn open(session_dir: impl AsRef<Path>) -> Result<Self, Error> {
        Self::open_with_options(session_dir, JournalOptions::default()).await
    }
    pub async fn open_with_options(
        session_dir: impl AsRef<Path>,
        options: JournalOptions,
    ) -> Result<Self, Error> {
        let root = session_dir.as_ref().join("journal");
        let disk = tokio::task::spawn_blocking(move || Disk::open(root, options))
            .await
            .map_err(|error| {
                Error::protocol_with_private_reason(
                    "journal blocking task failed",
                    format!("journal blocking task failed: {error}"),
                )
            })??;
        Ok(Self {
            state: Arc::new(Mutex::new(disk)),
        })
    }
    async fn run<T, F>(&self, operation: F) -> Result<T, Error>
    where
        T: Send + 'static,
        F: FnOnce(&mut Disk) -> Result<T, Error> + Send + 'static,
    {
        let state = self.state.clone();
        tokio::task::spawn_blocking(move || {
            let mut disk = state
                .lock()
                .map_err(|_| invalid("journal mutex is poisoned"))?;
            operation(&mut disk)
        })
        .await
        .map_err(|error| {
            Error::protocol_with_private_reason(
                "journal blocking task failed",
                format!("journal blocking task failed: {error}"),
            )
        })?
    }
}
impl History for FileJournal {
    async fn close(&self) -> Result<(), Error> {
        self.run(|disk| {
            disk.parent = None;
            disk.writable = false;
            drop(disk.lock.take());
            Ok(())
        })
        .await
    }
    async fn commit(
        &self,
        expected: Option<JournalCursor>,
        checkpoint: CreatorEnvelope,
    ) -> Result<JournalCursor, Error> {
        self.run(move |disk| disk.commit(expected, checkpoint))
            .await
    }
    async fn restore(&self, target: RestoreTarget) -> Result<RestorePoint, Error> {
        self.run(move |disk| {
            disk.ensure_open()?;
            let id = match target {
                RestoreTarget::Head => disk
                    .manifest
                    .head
                    .as_ref()
                    .ok_or_else(missing)?
                    .checkpoint_id
                    .clone(),
                RestoreTarget::Checkpoint { checkpoint_id } => checkpoint_id,
            };
            disk.point(&id)
        })
        .await
    }
    async fn travel(
        &self,
        expected: JournalCursor,
        direction: Travel,
    ) -> Result<RestorePoint, Error> {
        self.run(move |disk| {
            disk.parent = None;
            disk.check(&Some(expected))?;
            disk.point(&disk.target(&direction)?)
        })
        .await
    }
    async fn move_head(
        &self,
        expected: JournalCursor,
        target: JournalCursor,
        via: Travel,
    ) -> Result<JournalCursor, Error> {
        self.run(move |disk| {
            disk.parent = None;
            disk.move_head(expected, target, via, None)
        })
        .await
    }
}
impl Disk {
    fn file_versions(&mut self) -> Result<Option<super::file_versions::FileVersions>, Error> {
        if let Some(cached) = &self.cached_file_versions {
            return Ok(Some(cached.clone()));
        }
        self.ensure_open()?;
        let loaded = read_disk_file_versions(&self.root)?;
        self.cached_file_versions = loaded.clone();
        Ok(loaded)
    }
    fn mutation_ledger(&mut self) -> Result<Option<MutationLedger>, Error> {
        if let Some(cached) = &self.cached_mutation_ledger {
            return Ok(Some(cached.clone()));
        }
        self.ensure_open()?;
        let path = self.root.join(MUTATION_LEDGER);
        let legacy_session = self
            .manifest
            .head
            .as_ref()
            .map(|h| h.session_id.as_str())
            .unwrap_or("");
        let _ = (path, legacy_session);
        let loaded = read_disk_mutation_ledger_any(&self.root, Replay::RepairTail)?;
        self.cached_mutation_ledger = loaded.clone();
        Ok(loaded)
    }
    fn reserve_evidence(&mut self, bytes: u64) -> Result<(), Error> {
        self.ensure_writable()?;
        self.reserved_evidence = self.reserved_evidence.saturating_add(bytes);
        Ok(())
    }
    fn put_evidence(&mut self, data: Vec<u8>) -> Result<EvidenceRef, Error> {
        self.ensure_writable()?;
        if data.len() > MAX_EVIDENCE_BLOB_BYTES {
            return Err(Error::Limit("mutation evidence blob exceeds byte limit".into()));
        }
        let digest = format!("{:x}", Sha256::digest(&data));
        let length = data.len() as u64;
        let dir = self.root.join("evidence");
        fs::create_dir_all(&dir)?;
        if let Some(existing) = self.load_evidence(&digest)? {
            if existing != data {
                return Err(invalid("immutable mutation evidence file changed"));
            }
            return Ok(EvidenceRef { sha256: digest, length });
        }
        let cap = self.options.max_frame_bytes;
        let path = if data.len() > cap {
            dir.join(format!("{digest}.frames"))
        } else {
            dir.join(&digest)
        };
        if let Err(error) = atomic_file(&path, |file| crate::record_frames::write(file, &data, cap)) {
            self.writable = false;
            return Err(error);
        }
        self.reserved_evidence = self.reserved_evidence.saturating_sub(length);
        Ok(EvidenceRef { sha256: digest, length })
    }
    fn get_evidence(&self, sha256: &str) -> Result<Vec<u8>, Error> {
        self.ensure_open()?;
        valid_hash(sha256)?;
        self.load_evidence(sha256)?
            .ok_or_else(|| Error::config("mutation evidence blob not found"))
    }
    fn load_evidence(&self, sha256: &str) -> Result<Option<Vec<u8>>, Error> {
        let directory = self.root.join("evidence");
        let plain = open_evidence_file(&directory.join(sha256))?;
        let framed = open_evidence_file(&directory.join(format!("{sha256}.frames")))?;
        let bytes = match (plain, framed) {
            (None, None) => return Ok(None),
            (Some(file), None) => read_file_bytes(file, MAX_EVIDENCE_BLOB_BYTES)?,
            (None, Some(mut file)) => {
                use crate::record_frames::{self, MAGIC};
                let mut prefix = [0; MAGIC.len()];
                file.read_exact(&mut prefix)?;
                if &prefix != MAGIC {
                    return Err(invalid("invalid mutation evidence frame header"));
                }
                record_frames::read(prefix.as_slice().chain(file), MAX_EVIDENCE_BLOB_BYTES)?
            }
            (Some(_), Some(_)) => return Err(invalid("duplicate mutation evidence representation")),
        };
        if format!("{:x}", Sha256::digest(&bytes)) != sha256 {
            return Err(Error::protocol("mutation evidence sha256 mismatch"));
        }
        Ok(Some(bytes))
    }
    fn read_inbox(&mut self) -> Result<Option<super::communication::StoredInbox>, Error> {
        self.ensure_open()?;
        if let Some((cached, _)) = &self.cached_inbox {
            return Ok(Some(cached.clone()));
        }
        let loaded = read_disk_inbox(&self.root, Replay::RepairTail)?;
        if let Some(stored) = &loaded {
            let by_op = stored
                .inbox
                .receipts
                .iter()
                .enumerate()
                .map(|(i, r)| (r.receipt.operation_id.clone(), i))
                .collect();
            self.cached_inbox = Some((stored.clone(), by_op));
        }
        Ok(loaded)
    }
    fn open(root: PathBuf, options: JournalOptions) -> Result<Self, Error> {
        options.validate()?;
        fs::create_dir_all(&root)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(root.join("lock"))?;
        lock.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => io::Error::new(
                io::ErrorKind::WouldBlock,
                "journal is already exclusively locked",
            ),
            TryLockError::Error(error) => error,
        })?;
        let path = root.join("manifest.json");
        let manifest = if path.try_exists()? {
            // Inspect version before strict decoding, rejecting schema 3 without
            // changing any of its artifacts or attempting an implicit migration.
            let value: serde_json::Value = read_record_json(&path)?;
            if value.get("version").and_then(serde_json::Value::as_u64)
                != Some(HISTORY_VERSION as u64)
            {
                return Err(invalid("unsupported journal schema; schema 4 is required"));
            }
            serde_json::from_value::<Manifest>(value)?
        } else {
            for entry in fs::read_dir(&root)? {
                if entry?.file_name() != "lock" {
                    return Err(invalid("journal data exists without a manifest"));
                }
            }
            let manifest = Manifest {
                version: HISTORY_VERSION,
                head: None,
                redo: None,
                last_travel: None,
            };
            write_record_json(&path, &manifest, options.max_frame_bytes)?;
            manifest
        };
        if let Some(redo) = &manifest.redo {
            valid_hash(redo)?;
        }
        if manifest.head.is_none() && manifest.redo.is_some() {
            return Err(invalid("empty journal has redo metadata"));
        }
        fs::create_dir_all(root.join("nodes"))?;
        fs::create_dir_all(root.join("blobs"))?;
        fs::create_dir_all(root.join("redo"))?;
        fs::create_dir_all(root.join("evidence"))?;
        #[cfg(unix)]
        let ancestry_incarnation = {
            let root = root.canonicalize()?;
            let directory = root
                .parent()
                .ok_or_else(|| invalid("journal path has no parent"))?;
            directory_incarnation(directory, &root, &root.join("nodes"))?
        };
        let mut disk = Self {
            #[cfg(unix)]
            ancestry_incarnation,
            root,
            lock: Some(lock),
            manifest,
            options,
            writable: true,
            parent: None,
            reserved_evidence: 0,
            ancestry_index: None,
            cached_inbox: None,
            cached_file_versions: None,
            cached_mutation_ledger: None,
        };
        if let Some(head) = &disk.manifest.head {
            let point = disk.point(&head.checkpoint_id)?;
            if point.cursor != *head {
                return Err(invalid(
                    "journal manifest does not match its published head",
                ));
            }
            disk.parent = Some(point);
        }
        Ok(disk)
    }
    fn point(&self, id: &str) -> Result<RestorePoint, Error> {
        let head = self.manifest.head.as_ref().ok_or_else(missing)?;
        let nodes = self.root.join("nodes");
        let blobs = self.root.join("blobs");
        incremental::restore(
            id,
            &head.session_id,
            usize::MAX,
            |id, limit| read_node_bytes(&nodes, id, limit),
            |id, limit| read_blob_bytes(&blobs, id, limit),
        )
    }
    fn check(&self, expected: &Option<JournalCursor>) -> Result<(), Error> {
        self.ensure_open()?;
        if &self.manifest.head != expected {
            return Err(conflict());
        }
        Ok(())
    }
    fn redo_node(&self) -> Result<RedoNode, Error> {
        let id = self.manifest.redo.as_ref().ok_or_else(missing)?;
        valid_hash(id)?;
        let node: RedoNode = read_record_json(&self.root.join("redo").join(format!("{id}.json")))?;
        valid_hash(&node.checkpoint_id)?;
        if let Some(next) = &node.next {
            valid_hash(next)?;
        }
        if node.version != HISTORY_VERSION || node.kind != "redo" || content_hash(&node)? != *id {
            return Err(invalid("redo content hash or schema mismatch"));
        }
        Ok(node)
    }
    fn target(&self, via: &Travel) -> Result<String, Error> {
        match via {
            Travel::Undo => {
                let head = self.manifest.head.as_ref().ok_or_else(missing)?;
                let bytes =
                    read_node_bytes(&self.root.join("nodes"), &head.checkpoint_id, usize::MAX)?;
                let node = verify_node_metadata(&bytes, &head.checkpoint_id, &head.session_id)?;
                node.parent.ok_or_else(missing)
            }
            Travel::Redo => Ok(self.redo_node()?.checkpoint_id),
            Travel::To { checkpoint_id } | Travel::UndoTo { checkpoint_id } => {
                Ok(checkpoint_id.clone())
            }
        }
    }
    fn ensure_open(&self) -> Result<(), Error> {
        if self.lock.is_none() {
            return Err(Error::Closed);
        }
        Ok(())
    }
    fn ensure_writable(&self) -> Result<(), Error> {
        self.ensure_open()?;
        if !self.writable {
            return Err(invalid(
                "journal is no longer writable after a persistence failure",
            ));
        }
        Ok(())
    }
    fn publish(&mut self, manifest: Manifest) -> Result<(), Error> {
        let result = write_record_json(
            &self.root.join("manifest.json"),
            &manifest,
            self.options.max_frame_bytes,
        );
        if result.is_err() {
            self.writable = false;
        }
        result?;
        self.manifest = manifest;
        Ok(())
    }
    fn commit(
        &mut self,
        expected: Option<JournalCursor>,
        checkpoint: CreatorEnvelope,
    ) -> Result<JournalCursor, Error> {
        self.commit_with_mutations(expected, checkpoint, Vec::new())
    }
    fn commit_with_mutations(
        &mut self,
        expected: Option<JournalCursor>,
        checkpoint: CreatorEnvelope,
        mutations: Vec<AgentMutationRecord>,
    ) -> Result<JournalCursor, Error> {
        self.ensure_writable()?;
        self.check(&expected)?;
        checkpoint.validate()?;
        for mutation in &mutations {
            mutation.validate()?;
        }
        let current = if let Some(head) = &expected {
            if head.session_id != checkpoint.session_id {
                return Err(conflict());
            }
            let bytes = read_node_bytes(&self.root.join("nodes"), &head.checkpoint_id, usize::MAX)?;
            let node = Checkpoint::decode(&bytes, &head.checkpoint_id, &head.session_id)?;
            let old = match self.parent.take().filter(|old| old.cursor == *head) {
                Some(old) => {
                    let payload = read_blob_bytes(
                        &self.root.join("blobs"),
                        node.payload_digest(),
                        usize::MAX,
                    )?;
                    node.verify_payload(&payload)?;
                    old
                }
                None => self.point(&head.checkpoint_id)?,
            };
            if mutations.is_empty() && canonical_bytes(&old.checkpoint)? == canonical_bytes(&checkpoint)? {
                self.parent = Some(old);
                return Ok(head.clone());
            }
            Some((old, node.replay()))
        } else {
            None
        };
        let parent = expected.map(|head| head.checkpoint_id);
        let (node, payload) = Checkpoint::encode_with_mutations(
            current
                .as_ref()
                .map(|(point, replay)| (&point.cursor, &point.checkpoint, *replay)),
            &checkpoint,
            mutations,
        )?;
        // Identifiers are SHA-256 of the canonical envelope and payload bytes.
        let bytes = canonical_bytes(&node)?;
        let result = immutable_record(
            &self
                .root
                .join("blobs")
                .join(format!("{}.json", node.payload_digest())),
            &payload,
            self.options.max_frame_bytes,
        );
        if result.is_err() {
            self.writable = false;
        }
        result?;
        let id = node.id()?;
        let cursor = node.cursor(id.clone());
        let node_path = self.root.join("nodes").join(format!("{id}.json"));
        let result = immutable_record(&node_path, &bytes, self.options.max_frame_bytes);
        if result.is_err() {
            self.writable = false;
        }
        result?;
        let verified = VerifiedNode {
            id: id.clone(),
            parent,
            epoch: cursor.epoch,
            request_head: checkpoint.request_head.clone(),
        };
        let node_len = ancestry_file_metadata(&node_path)?.len();
        if let Some(index) = self.ancestry_index.as_mut() {
            index.nodes.insert(id.clone(), (node_len, verified.clone()));
        }
        let _ = append_ancestry_wal_entry(&self.root, &checkpoint.session_id, &id, node_len, &verified);
        self.publish(Manifest {
            version: HISTORY_VERSION,
            head: Some(cursor.clone()),
            redo: None,
            last_travel: self.manifest.last_travel.clone(),
        })?;
        self.parent = Some(RestorePoint {
            cursor: cursor.clone(),
            parent: node.parent().cloned(),
            checkpoint,
        });
        Ok(cursor)
    }
    fn move_head(
        &mut self,
        expected: JournalCursor,
        target: JournalCursor,
        via: Travel,
        witness: Option<TravelCommit>,
    ) -> Result<JournalCursor, Error> {
        self.ensure_writable()?;
        self.check(&Some(expected.clone()))?;
        if self.point(&self.target(&via)?)?.cursor != target {
            return Err(conflict());
        }
        let mut manifest = self.manifest.clone();
        match via {
            Travel::Undo | Travel::UndoTo { .. } => {
                let node = RedoNode {
                    version: HISTORY_VERSION,
                    kind: "redo".into(),
                    checkpoint_id: expected.checkpoint_id,
                    next: manifest.redo.clone(),
                };
                let id = content_hash(&node)?;
                let result = immutable_record(
                    &self.root.join("redo").join(format!("{id}.json")),
                    &canonical_bytes(&node)?,
                    self.options.max_frame_bytes,
                );
                if result.is_err() {
                    self.writable = false;
                }
                result?;
                manifest.redo = Some(id);
            }
            Travel::Redo => manifest.redo = self.redo_node()?.next,
            Travel::To { .. } => manifest.redo = None,
        }
        manifest.head = Some(target.clone());
        if let Some(witness) = witness {
            manifest.last_travel = Some(witness);
        }
        self.publish(manifest)?;
        Ok(target)
    }
}
#[cfg(unix)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    identity: (u64, u64),
    len: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

#[cfg(not(unix))]
#[derive(PartialEq, Eq)]
struct FileStamp;

#[cfg(unix)]
fn identity(metadata: &fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (metadata.dev(), metadata.ino())
}

fn stamp(metadata: &fs::Metadata) -> Option<FileStamp> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(FileStamp {
            identity: identity(metadata),
            len: metadata.len(),
            mtime: (metadata.mtime(), metadata.mtime_nsec()),
            ctime: (metadata.ctime(), metadata.ctime_nsec()),
        })
    }
    #[cfg(not(unix))]
    {
        // Do not use portable mtime/length alone as a replacement witness.
        let _ = metadata;
        None
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct FileScope {
    nodes: PathBuf,
    session: String,
    #[cfg(unix)]
    incarnation: [(u64, u64); 3],
}

static ANCESTRY: OnceLock<Scopes<FileScope, Cache<FileStamp>>> = OnceLock::new();

#[cfg(unix)]
fn directory_incarnation(
    directory: &Path,
    root: &Path,
    nodes: &Path,
) -> Result<[(u64, u64); 3], Error> {
    Ok([
        identity(&fs::metadata(directory)?),
        identity(&fs::metadata(root)?),
        identity(&fs::metadata(nodes)?),
    ])
}

fn ancestry_scope(directory: &Path, session: &str) -> Result<FileScope, Error> {
    let directory = directory.canonicalize()?;
    let root = directory.join("journal");
    let nodes = root.join("nodes");
    if root.canonicalize()? != root || nodes.canonicalize()? != nodes {
        return Err(invalid("journal ancestry escapes session directory"));
    }
    Ok(FileScope {
        #[cfg(unix)]
        incarnation: directory_incarnation(&directory, &root, &nodes)?,
        nodes,
        session: session.to_owned(),
    })
}

fn inspect_metadata(
    directory: &Path,
    session: &str,
    head: String,
    byte_budget: usize,
    stop: impl FnMut(&VerifiedNode) -> bool,
) -> Result<Vec<VerifiedNode>, Error> {
    inspect_scoped_metadata(
        directory,
        ancestry_scope(directory, session)?,
        head,
        byte_budget,
        stop,
    )
}

fn inspect_scoped_metadata(
    directory: &Path,
    key: FileScope,
    head: String,
    byte_budget: usize,
    stop: impl FnMut(&VerifiedNode) -> bool,
) -> Result<Vec<VerifiedNode>, Error> {
    if ancestry_scope(directory, &key.session)? != key {
        return Err(conflict());
    }
    let scope = ANCESTRY.get_or_init(Default::default).get(key.clone())?;
    let mut cache = scope.try_lock().map_err(|error| match error {
        std::sync::TryLockError::WouldBlock => Error::Busy,
        std::sync::TryLockError::Poisoned(_) => cache_failure(),
    })?;
    let journal_root = key.nodes.parent().unwrap_or(directory);
    let file_index = load_file_ancestry_index(journal_root, &key.session);
    let selected = cache.walk(
        head,
        byte_budget,
        |id| {
            let meta = ancestry_file_metadata(&key.nodes.join(format!("{id}.json")))?;
            if let Some((indexed_len, _)) = file_index.nodes.get(id)
                && *indexed_len == meta.len()
            {
                return Ok((stamp(&meta), 0));
            }
            let size = usize::try_from(meta.len()).map_err(|_| {
                Error::Limit("journal ancestry hydration byte budget exceeded".into())
            })?;
            Ok((stamp(&meta), size))
        },
        |id, size, expected_stamp| {
            let path = key.nodes.join(format!("{id}.json"));
            if let Some((indexed_len, node)) = file_index.nodes.get(id) {
                let meta = ancestry_file_metadata(&path)?;
                if *indexed_len == meta.len() && stamp(&meta).as_ref() == expected_stamp {
                    return Ok(node.clone());
                }
            }
            let file = File::open(&path)?;
            if stamp(&file.metadata()?).as_ref() != expected_stamp {
                return Err(conflict());
            }
            let bytes = crate::record_frames::read(file, size)?;
            let node = verify_node_metadata(&bytes, id, &key.session)?;
            if stamp(&ancestry_file_metadata(&path)?).as_ref() != expected_stamp {
                return Err(conflict());
            }
            Ok(node)
        },
        stop,
    )?;
    if ancestry_scope(directory, &key.session)? != key {
        return Err(conflict());
    }
    Ok(selected)
}

fn ancestry_file_metadata(path: &Path) -> Result<fs::Metadata, Error> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(invalid("journal ancestry node is not an ordinary file"));
    }
    Ok(metadata)
}

#[derive(Serialize, Deserialize, Default)]
struct FileAncestryIndex {
    session_id: String,
    nodes: std::collections::HashMap<String, (u64, VerifiedNode)>,
}

const ANCESTRY_INDEX_FILE: &str = "ancestry_index.json";
const ANCESTRY_WAL_FILE: &str = "ancestry.log";
const COMMUNICATION_WAL: &str = "communication.wal";
const FILE_VERSIONS_WAL: &str = "file_versions.wal";
const MUTATION_LEDGER_WAL: &str = "mutation_ledger.wal";
const SIDECAR_WAL_MAGIC: &[u8; 8] = b"MCWAL\x01\0\0";

#[derive(Serialize, Deserialize)]
struct AncestryWalEntry {
    session_id: String,
    id: String,
    len: u64,
    node: VerifiedNode,
}

#[derive(Serialize, Deserialize)]
enum InboxWalFrame {
    Full(super::communication::StoredInbox),
    Delta {
        revision: u64,
        next_ordinal: u64,
        added_receipts: Vec<OperationReceipt>,
        consumed_ops: Vec<String>,
        pending: Vec<AcceptedCarrier>,
    },
}

#[derive(Serialize, Deserialize)]
enum FileVersionsWalFrame {
    Full(super::file_versions::FileVersions),
    Delta {
        header: microcrab_session::runtime::journal::file_versions_types::FileVersionHeader,
        changed: Vec<(String, microcrab_session::runtime::journal::file_versions_types::Entry)>,
    },
}

#[derive(Serialize, Deserialize)]
enum MutationLedgerWalFrame {
    Full(MutationLedger),
    Update {
        version: u8,
        session: String,
        revision: u64,
        seed: Option<String>,
        controlled_state_ref: Option<EvidenceRef>,
        in_flight: Option<PendingMutation>,
        settled_buffer: Vec<AgentMutationRecord>,
        travel_failure: Option<TravelFailureRecord>,
        last_travel: Option<PendingTravelCommit>,
        added_barriers: Vec<String>,
    },
}

fn append_wal_frame(path: &Path, value: &impl Serialize) -> Result<(), Error> {
    let payload = serde_json::to_vec(value)?;
    let len = u64::try_from(payload.len()).map_err(|_| invalid("wal payload overflow"))?;
    let checksum: [u8; 32] = Sha256::digest(&payload).into();
    let mut frame = Vec::with_capacity(8 + 8 + 32 + payload.len());
    frame.extend_from_slice(SIDECAR_WAL_MAGIC);
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(&checksum);
    frame.extend_from_slice(&payload);
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(&frame)?;
    file.sync_all()?;
    Ok(())
}

fn read_wal_frames<T: DeserializeOwned>(path: &Path, mode: Replay) -> Result<Vec<T>, Error> {
    crate::wal::read_frames(path, SIDECAR_WAL_MAGIC, mode)
}

fn read_unbounded_json<T: DeserializeOwned>(path: &Path) -> Result<T, Error> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(invalid("journal sidecar is not an ordinary file"));
    }
    let bytes = fs::read(path)?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn read_disk_inbox(root: &Path, mode: Replay) -> Result<Option<super::communication::StoredInbox>, Error> {
    let legacy = root.join("communication.json");
    let mut current: Option<super::communication::StoredInbox> = if legacy.try_exists()? {
        Some(read_unbounded_json(&legacy)?)
    } else {
        None
    };
    let frames: Vec<InboxWalFrame> = read_wal_frames(&root.join(COMMUNICATION_WAL), mode)?;
    if !frames.is_empty() {
        let mut by_op: HashMap<String, usize> = current
            .as_ref()
            .map(|c| {
                c.inbox
                    .receipts
                    .iter()
                    .enumerate()
                    .map(|(i, r)| (r.receipt.operation_id.clone(), i))
                    .collect()
            })
            .unwrap_or_default();
        for frame in frames {
            match frame {
                InboxWalFrame::Full(full) => {
                    by_op = full
                        .inbox
                        .receipts
                        .iter()
                        .enumerate()
                        .map(|(i, r)| (r.receipt.operation_id.clone(), i))
                        .collect();
                    current = Some(full);
                }
                InboxWalFrame::Delta {
                    revision,
                    next_ordinal,
                    added_receipts,
                    consumed_ops,
                    pending,
                } => {
                    let Some(stored) = current.as_mut() else {
                        return Err(invalid("communication wal delta without baseline"));
                    };
                    stored.inbox.revision = revision;
                    stored.inbox.next_ordinal = next_ordinal;
                    for op in consumed_ops {
                        if let Some(&idx) = by_op.get(&op) {
                            stored.inbox.receipts[idx].receipt.status = DeliveryStatus::Consumed;
                        }
                    }
                    for receipt in added_receipts {
                        let idx = stored.inbox.receipts.len();
                        by_op.insert(receipt.receipt.operation_id.clone(), idx);
                        stored.inbox.receipts.push(receipt);
                    }
                    stored.inbox.pending = pending;
                }
            }
        }
    }
    Ok(current)
}

fn compute_inbox_delta(
    prev: &super::communication::StoredInbox,
    next: &super::communication::StoredInbox,
    by_op: Option<&HashMap<String, usize>>,
) -> Result<Option<Option<InboxWalFrame>>, Error> {
    if prev.session_id != next.session_id || prev.agent_id != next.agent_id {
        return Ok(None);
    }
    if next.inbox.revision == prev.inbox.revision {
        if next.inbox == prev.inbox {
            return Ok(Some(None));
        }
        return Ok(None);
    }
    let Some(expected_rev) = prev.inbox.revision.checked_add(1) else {
        return Ok(None);
    };
    if next.inbox.revision != expected_rev
        || next.inbox.next_ordinal < prev.inbox.next_ordinal
        || next.inbox.receipts.len() < prev.inbox.receipts.len()
    {
        return Ok(None);
    }
    let Some(by_op) = by_op else {
        return Ok(None);
    };
    let prev_len = prev.inbox.receipts.len();
    let added_receipts = next.inbox.receipts[prev_len..].to_vec();
    let mut consumed_ops = Vec::new();
    for carrier in &prev.inbox.pending {
        if let Some(&idx) = by_op.get(&carrier.operation_id) {
            let before = &prev.inbox.receipts[idx];
            let after = &next.inbox.receipts[idx];
            if !before.same_admission(after) {
                return Err(Error::config("communication receipt cannot be replaced or replayed"));
            }
            if before.receipt.status != after.receipt.status {
                if after.receipt.status != DeliveryStatus::Consumed {
                    return Err(Error::config("communication receipt status regressed"));
                }
                consumed_ops.push(carrier.operation_id.clone());
            }
        }
    }
    for carrier in &next.inbox.pending {
        if let Some(&idx) = by_op.get(&carrier.operation_id)
            && idx < prev_len
        {
            let before = &prev.inbox.receipts[idx];
            let after = &next.inbox.receipts[idx];
            if !before.same_admission(after)
                || before.receipt.status != DeliveryStatus::Queued
                || after.receipt.status != DeliveryStatus::Queued
            {
                return Err(Error::config("communication receipt cannot be replaced or replayed"));
            }
        }
    }
    for receipt in &added_receipts {
        if by_op.contains_key(&receipt.receipt.operation_id)
            || receipt.receipt.ordinal <= prev.inbox.next_ordinal
            || receipt.receipt.ordinal > next.inbox.next_ordinal
        {
            return Ok(None);
        }
    }
    if consumed_ops.is_empty() && added_receipts.is_empty() && next.inbox.pending == prev.inbox.pending {
        return Ok(None);
    }
    Ok(Some(Some(InboxWalFrame::Delta {
        revision: next.inbox.revision,
        next_ordinal: next.inbox.next_ordinal,
        added_receipts,
        consumed_ops,
        pending: next.inbox.pending.clone(),
    })))
}

fn read_disk_file_versions(root: &Path) -> Result<Option<super::file_versions::FileVersions>, Error> {
    let legacy = root.join(FILE_VERSIONS);
    let mut current: Option<super::file_versions::FileVersions> = if legacy.try_exists()? {
        Some(read_unbounded_json(&legacy)?)
    } else {
        None
    };
    let frames: Vec<FileVersionsWalFrame> = read_wal_frames(&root.join(FILE_VERSIONS_WAL), Replay::RepairTail)?;
    if !frames.is_empty() {
        for frame in frames {
            match frame {
                FileVersionsWalFrame::Full(full) => current = Some(full),
                FileVersionsWalFrame::Delta { header, changed } => {
                    let Some(prev) = current.take() else {
                        return Err(invalid("file versions wal delta without baseline"));
                    };
                    let mut entries = prev.entries().clone();
                    for (k, v) in changed {
                        entries.insert(k, v);
                    }
                    current = Some(super::file_versions::FileVersions::from_parts(header, entries));
                }
            }
        }
    }
    Ok(current)
}

fn read_disk_mutation_ledger_any(root: &Path, mode: Replay) -> Result<Option<MutationLedger>, Error> {
    let legacy = root.join(MUTATION_LEDGER);
    let mut current: Option<MutationLedger> = if legacy.try_exists()? {
        Some(read_unbounded_json(&legacy)?)
    } else {
        None
    };
    let frames: Vec<MutationLedgerWalFrame> = read_wal_frames(&root.join(MUTATION_LEDGER_WAL), mode)?;
    if !frames.is_empty() {
        for frame in frames {
            match frame {
                MutationLedgerWalFrame::Full(full) => current = Some(full),
                MutationLedgerWalFrame::Update {
                    version,
                    session,
                    revision,
                    seed,
                    controlled_state_ref,
                    in_flight,
                    settled_buffer,
                    travel_failure,
                    last_travel,
                    added_barriers,
                } => {
                    let Some(mut prev) = current.take() else {
                        return Err(invalid("mutation ledger wal update without baseline"));
                    };
                    prev.version = version;
                    prev.session = session;
                    prev.revision = revision;
                    prev.seed = seed;
                    prev.controlled_state_ref = controlled_state_ref;
                    prev.in_flight = in_flight;
                    prev.settled_buffer = settled_buffer;
                    prev.travel_failure = travel_failure;
                    prev.last_travel = last_travel;
                    prev.irreversible_barriers.extend(added_barriers);
                    current = Some(prev);
                }
            }
        }
    }
    Ok(current)
}

fn read_disk_mutation_ledger(root: &Path, session: &str) -> Result<Option<MutationLedger>, Error> {
    let Some(ledger) = read_disk_mutation_ledger_any(root, Replay::Inspect)? else {
        return Ok(None);
    };
    ledger.validate(session)?;
    Ok(Some(ledger))
}

fn load_file_ancestry_index(journal_root: &Path, session_id: &str) -> FileAncestryIndex {
    let path = journal_root.join(ANCESTRY_INDEX_FILE);
    let mut index = match read_unbounded_json::<FileAncestryIndex>(&path) {
        Ok(idx) if idx.session_id == session_id => idx,
        _ => FileAncestryIndex {
            session_id: session_id.to_owned(),
            nodes: Default::default(),
        },
    };
    if let Ok(entries) = read_wal_frames::<AncestryWalEntry>(&journal_root.join(ANCESTRY_WAL_FILE), Replay::Inspect) {
        for entry in entries {
            if entry.session_id == session_id {
                index.nodes.insert(entry.id, (entry.len, entry.node));
            }
        }
    }
    index
}

fn append_ancestry_wal_entry(
    journal_root: &Path,
    session_id: &str,
    id: &str,
    len: u64,
    node: &VerifiedNode,
) -> Result<(), Error> {
    append_wal_frame(
        &journal_root.join(ANCESTRY_WAL_FILE),
        &AncestryWalEntry {
            session_id: session_id.to_owned(),
            id: id.to_owned(),
            len,
            node: node.clone(),
        },
    )
}

fn read_node_bytes(nodes: &Path, id: &str, limit: usize) -> Result<Vec<u8>, Error> {
    valid_hash(id)?;
    read_record(&nodes.join(format!("{id}.json")), limit)
}

fn read_blob_bytes(blobs: &Path, id: &str, limit: usize) -> Result<Vec<u8>, Error> {
    valid_hash(id)?;
    read_record(&blobs.join(format!("{id}.json")), limit)
}

fn read_record(path: &Path, limit: usize) -> Result<Vec<u8>, Error> {
    ancestry_file_metadata(path)?;
    crate::record_frames::read(File::open(path)?, limit)
}

fn open_evidence_file(path: &Path) -> Result<Option<File>, Error> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(Some(File::open(path)?)),
        Ok(_) => Err(invalid("evidence blob is not an ordinary file")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn read_file_bytes(file: File, limit: usize) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(invalid("journal value exceeds byte budget"));
    }
    Ok(bytes)
}

fn read_record_json<T: DeserializeOwned>(path: &Path) -> Result<T, Error> {
    Ok(serde_json::from_slice(&read_record(path, usize::MAX)?)?)
}

fn immutable_record(path: &Path, bytes: &[u8], cap: usize) -> Result<(), Error> {
    if path.try_exists()? {
        if read_record(path, bytes.len())? != bytes {
            return Err(invalid("immutable history file changed"));
        }
        return Ok(());
    }
    atomic_file(path, |file| crate::record_frames::write(file, bytes, cap))
}
fn write_record_json<T: Serialize>(path: &Path, value: &T, cap: usize) -> Result<(), Error> {
    let bytes = serde_json::to_vec(value)?;
    atomic_file(path, |file| crate::record_frames::write(file, &bytes, cap))
}

fn atomic_file(path: &Path, write: impl FnOnce(&mut File) -> io::Result<()>) -> Result<(), Error> {
    let parent = path
        .parent()
        .ok_or_else(|| invalid("journal path has no parent"))?;
    // Temporary identity is never stored in a record or manifest.
    let temporary = parent.join(format!(".tmp-{}", uuid::Uuid::new_v4()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    write(&mut file)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&temporary, path)?;
    sync_directory(parent)
}
#[cfg(unix)]
fn sync_directory(path: &Path) -> Result<(), Error> {
    File::open(path)?.sync_all()?;
    Ok(())
}
// Windows has no portable std directory fsync; files flush before atomic rename.
#[cfg(not(unix))]
fn sync_directory(_path: &Path) -> Result<(), Error> {
    Ok(())
}
