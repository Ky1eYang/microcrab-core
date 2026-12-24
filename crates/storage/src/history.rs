//! Creator history serializes publication and stages conversation head selection until recovery commits it.
mod backend;
#[cfg(test)]
mod commit_observer_tests;
mod communication;
#[doc(hidden)]
pub use backend::RuntimeJournalBackend;
pub use backend::{inspect_request_heads, load_history_point, read_inbox_bytes};
pub use communication::{InboxBatch, InboxReceiptChange, inspect_inbox_bytes};
mod file_versions;
mod mutations;
mod types;
mod undo;
#[cfg(test)]
mod undo_tests;

use crate::ir::{DEFAULT_CONTENT_FRAME_BYTES, MemoryStorageInstance, RuntimeStoragePort, SessionScope};
use microcrab_session::runtime::journal::{
    AdmissionCheckpoint, AgentMutationRecord, EvidenceRef, MutationDirection, MutationLedger,
};
use microcrab_session::{Error, Journal, Recover};
use std::sync::Arc;
use tokio::sync::Mutex;
pub use types::*;

#[allow(dead_code)]
fn undo_boundary(
    head: &str,
    mut node: impl FnMut(
        &str,
    ) -> Result<
        (
            Option<String>,
            Option<microcrab_session::NavigationBoundary>,
        ),
        Error,
    >,
) -> Result<Option<String>, Error> {
    use microcrab_session::NavigationBoundary;
    let (parent, boundary) = node(head)?;
    let Some(mut id) = parent else {
        return Ok(None);
    };
    let skip_internal = matches!(
        boundary,
        Some(NavigationBoundary::EpochInitial | NavigationBoundary::InterTurn)
    );
    let mut seen = std::collections::HashSet::from([head.to_owned()]);
    for _ in 0..1024 {
        if !seen.insert(id.clone()) {
            return Err(Error::protocol("checkpoint navigation ancestry cycle"));
        }
        let (parent, boundary) = node(&id)?;
        if !skip_internal || boundary != Some(NavigationBoundary::Internal) {
            return Ok(Some(id));
        }
        let Some(parent) = parent else {
            return Ok(None);
        };
        id = parent;
    }
    Err(Error::Limit("checkpoint navigation ancestry budget".into()))
}

struct Pending {
    // Dropping the proposal wakes late execution checkpoints on every exit path.
    settled: tokio::sync::watch::Sender<()>,
    operation_id: Option<uuid::Uuid>,
    expected: JournalCursor,
    target: JournalCursor,
    via: Travel,
    request_head: Option<String>,
    recover_hash: String,
    model_selection: Option<ModelSelection>,
    route_witness: Option<String>,
}
struct Selection {
    model_selection: Option<ModelSelection>,
    route_witness: Option<String>,
    prepared_model_selection: Option<ModelSelection>,
    prepared_route_witness: Option<Option<String>>,
    head: Option<JournalCursor>,
    pending: Option<Pending>,
    // Changes only with acknowledged history publication, never preview events.
    availability: Option<HistoryAvailable>,
    // Derived prefix, never a history authority. Normal commits only extend the
    // selected immutable parent chain; recovered() invalidates on every travel,
    // including To(current), so equal marker IDs on siblings cannot alias.
    compacted: Option<(String, Vec<CreatorEnvelope>)>,
    // Runtime-only continuity certificate. Commits retain it; selection changes
    // invalidate it even when travel selects the same content-addressed head.
    lineage: String,
    display_epoch: Option<u64>,
    display_baseline_generation: Option<u64>,
    display_marker: Option<String>,
    display_prefix: Option<microcrab_session::context::SnapshotItems>,
    display_admission: Option<AdmissionCheckpoint>,
}
/// Secondary projections observe an acknowledged new checkpoint before the next
/// commit or producer proceeds. Implementations must not reenter this Journal;
/// projection failure is reported by the observer and cannot undo durable history.
#[async_trait::async_trait]
pub trait CommitObserver: Send + Sync {
    async fn committed(&self, cursor: &JournalCursor);
}

#[derive(Clone)]
pub struct CreatorJournal {
    backend: Arc<backend::RuntimeJournalBackend>,
    session_id: String,
    task_checkpoint: Arc<Mutex<()>>,
    selection: Arc<Mutex<Selection>>,
    inbox_cache: Arc<Mutex<Option<communication::StoredInbox>>>,
    anchor: Arc<std::sync::Mutex<AuditAnchor>>,
    commit_observer: Arc<std::sync::Mutex<Option<Arc<dyn CommitObserver>>>>,
}
impl CreatorJournal {
    pub fn install_commit_observer(&self, observer: Arc<dyn CommitObserver>) -> Result<(), Error> {
        let mut installed = self
            .commit_observer
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if installed.is_some() {
            return Err(Error::config("journal commit observer already installed"));
        }
        *installed = Some(observer);
        Ok(())
    }

    /// Open a journal directly over any scoped `RuntimeStoragePort` (`Memory`, `File`, `Sqlite`, `Postgres`).
    pub async fn open(
        storage: Arc<dyn RuntimeStoragePort>,
        owner: impl Into<String>,
        session_id: impl Into<String>,
        restore: bool,
    ) -> Result<(Self, Option<Recover>), Error> {
        let session_id = session_id.into();
        let backend = backend::RuntimeJournalBackend::new(storage, owner, session_id.clone());
        Self::from_backend(backend, session_id, restore).await
    }

    /// Attach to a process-local `MemoryStorageInstance`. Reopening never implies restart durability.
    pub async fn open_memory(
        memory: Arc<MemoryStorageInstance>,
        session_id: String,
        restore: bool,
    ) -> Result<(Self, Option<Recover>), Error> {
        memory
            .ensure_ephemeral_session(SessionScope {
                owner: "ephemeral".into(),
                root_session: session_id.clone(),
                session_id: session_id.clone(),
                parent_session: None,
                project_id: None,
            })
            .map_err(crate::ir::map_store_error)?;
        Self::open(memory, "ephemeral", session_id, restore).await
    }

    /// Convenience constructor backed by a fresh volatile `MemoryStorageInstance`.
    pub async fn ephemeral(session_id: impl Into<String>) -> Result<(Self, Option<Recover>), Error> {
        let memory = Arc::new(MemoryStorageInstance::new(
            "ephemeral",
            DEFAULT_CONTENT_FRAME_BYTES,
        ));
        Self::open_memory(memory, session_id.into(), false).await
    }

    async fn from_backend(
        backend: backend::RuntimeJournalBackend,
        session_id: String,
        restore: bool,
    ) -> Result<(Self, Option<Recover>), Error> {
        Box::pin(Self::from_backend_inner(backend, session_id, restore)).await
    }

    async fn from_backend_inner(
        backend: backend::RuntimeJournalBackend,
        session_id: String,
        restore: bool,
    ) -> Result<(Self, Option<Recover>), Error> {
        let point = if restore {
            Some(backend.restore(RestoreTarget::Head).await?)
        } else {
            None
        };
        if point
            .as_ref()
            .is_some_and(|point| point.cursor.session_id != session_id)
        {
            return Err(Error::config(
                "session directory belongs to another creator id",
            ));
        }
        let model_selection = point
            .as_ref()
            .and_then(|point| point.checkpoint.model_selection.clone());
        let route_witness = point
            .as_ref()
            .and_then(|point| point.checkpoint.route_witness.clone());
        let (point, recover) = match point {
            Some(point) => {
                let cursor = point.cursor;
                let request_head = point.checkpoint.request_head;
                (Some((cursor, request_head)), Some(point.checkpoint.recover))
            }
            None => (None, None),
        };
        let lineage = uuid::Uuid::new_v4().to_string();
        let anchor = Arc::new(std::sync::Mutex::new(AuditAnchor {
            display_lineage: lineage.clone(),
            history_head: point
                .as_ref()
                .map(|(cursor, _)| cursor.checkpoint_id.clone()),
            request_head: point
                .as_ref()
                .and_then(|(_, request_head)| request_head.clone()),
        }));
        Ok((
            Self {
                backend: Arc::new(backend),
                session_id,
                anchor,
                task_checkpoint: Arc::new(Mutex::new(())),
                inbox_cache: Arc::new(Mutex::new(None)),
                commit_observer: Arc::new(std::sync::Mutex::new(None)),
                selection: Arc::new(Mutex::new(Selection {
                    model_selection,
                    route_witness,
                    prepared_model_selection: None,
                    prepared_route_witness: None,
                    availability: if point.is_none() {
                        Some(HistoryAvailable {
                            undo: false,
                            redo: false,
                        })
                    } else {
                        None
                    },
                    lineage,
                    display_epoch: recover.as_ref().map(|recover| recover.state.epoch_id),
                    display_baseline_generation: recover
                        .as_ref()
                        .map(|recover| recover.context.baseline_generation),
                    display_marker: recover.as_ref().and_then(|recover| {
                        recover
                            .context
                            .compaction
                            .as_ref()
                            .map(|marker| marker.id.clone())
                    }),
                    display_admission: None,
                    display_prefix: recover.as_ref().map(|r| r.context.items.clone()),
                    head: point.map(|(cursor, _)| cursor),
                    pending: None,
                    compacted: None,
                })),
            },
            recover,
        ))
    }
    /// Probe selected ancestry and retained redo without staging or moving travel.
    /// Successful results are cached until acknowledged history publication changes
    /// their meaning. First restored/traveled selection probes remain bounded by the
    /// existing checkpoint size limit; corrupt/inaccessible history remains an error.
    pub async fn model_selection(&self) -> Option<ModelSelection> {
        self.selection.lock().await.model_selection.clone()
    }
    /// The caller owns Session admission. This stages no durable mutation; the
    /// next checkpoint includes the route and Context in one immutable envelope.
    pub async fn prepare_model_route(
        &self,
        model: ModelSelection,
        witness: Option<String>,
    ) {
        let mut selection = self.selection.lock().await;
        selection.prepared_model_selection = Some(model);
        selection.prepared_route_witness = Some(witness);
    }
    /// Pending travel wins over the currently selected head. Neither path invents
    /// a witness for old history; callers explicitly rebuild an unwitnessed route.
    pub async fn restore_model_route(
        &self,
    ) -> Option<(
        JournalCursor,
        Option<ModelSelection>,
        Option<String>,
    )> {
        let selection = self.selection.lock().await;
        if let Some(pending) = &selection.pending {
            Some((
                pending.target.clone(),
                pending.model_selection.clone(),
                pending.route_witness.clone(),
            ))
        } else {
            selection.head.clone().map(|head| {
                (
                    head,
                    selection.model_selection.clone(),
                    selection.route_witness.clone(),
                )
            })
        }
    }
    pub async fn history_available(&self) -> Result<HistoryAvailable, Error> {
        let mut selection = self.selection.lock().await;
        let ledger = self.backend.load_mutation_ledger().await?;
        if ledger
            .as_ref()
            .is_some_and(|ledger| ledger.travel_failure.is_some())
        {
            let availability = HistoryAvailable {
                undo: false,
                redo: false,
            };
            selection.availability = Some(availability);
            return Ok(availability);
        }
        if let Some(availability) = selection.availability {
            return Ok(availability);
        }
        let Some(head) = selection.head.as_ref() else {
            return Ok(HistoryAvailable {
                undo: false,
                redo: false,
            });
        };
        let barriers: std::collections::BTreeSet<String> = ledger
            .map(|ledger| ledger.irreversible_barriers.into_iter().collect())
            .unwrap_or_default();
        let undo = if let Some(target_id) = self
            .backend
            .navigation_target(head.clone(), Travel::Undo)
            .await?
        {
            !self
                .backend
                .crosses_barrier(&head.checkpoint_id, &target_id, &head.session_id, &barriers)
                .await?
        } else {
            false
        };
        let redo = self
            .backend
            .navigation_target(head.clone(), Travel::Redo)
            .await?
            .is_some();
        let availability = HistoryAvailable { undo, redo };
        selection.availability = Some(availability);
        Ok(availability)
    }
    pub fn history_anchor(&self) -> Arc<std::sync::Mutex<AuditAnchor>> {
        self.anchor.clone()
    }
    fn acknowledge(&self, cursor: &JournalCursor, lineage: &str) {
        // Publish both fields while the durable selection is still locked.
        let mut anchor = self.anchor.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        anchor.history_head = Some(cursor.checkpoint_id.clone());
        anchor.display_lineage = lineage.to_owned();
    }
    /// Read the selected immutable checkpoint without restoring the workspace.
    /// Session activation remains a separate caller-owned operation.
    pub async fn head_recover(&self) -> Result<Option<Recover>, Error> {
        let selection = self.selection.lock().await;
        if selection.head.is_none() {
            return Ok(None);
        }
        Ok(Some(
            self.backend
                .restore(RestoreTarget::Head)
                .await?
                .checkpoint
                .recover,
        ))
    }
    /// Read the latest Context preceding each selected compaction. This is display
    /// history only: no restore/travel publication, Host IO or model Context edits.
    /// Work and retained bytes are bounded; unreadable ancestry fails explicitly.
    pub async fn compacted_history(
        &self,
        marker: Option<&microcrab_session::context::CompactionMarker>,
    ) -> Result<Vec<Recover>, Error> {
        Ok(self
            .compacted_history_with_evidence(marker)
            .await?
            .into_iter()
            .map(|checkpoint| checkpoint.recover)
            .collect())
    }
    /// The same selected compaction contexts with their immutable audit anchors.
    /// This shares traversal/cache/bounds with display history; no sibling lookup
    /// or new persistent representation is introduced.
    pub async fn compacted_history_with_evidence(
        &self,
        marker: Option<&microcrab_session::context::CompactionMarker>,
    ) -> Result<Vec<CreatorEnvelope>, Error> {
        let Some(marker) = marker else {
            return Ok(vec![]);
        };
        let mut selection = self.selection.lock().await;
        if let Some((id, history)) = &selection.compacted
            && id == &marker.id
        {
            return Ok(history.clone());
        }
        let Some(head) = selection.head.as_ref() else {
            return Ok(vec![]);
        };
        fn finish(
            selection: &mut Selection,
            marker: &str,
            mut history: Vec<CreatorEnvelope>,
        ) -> Vec<CreatorEnvelope> {
            history.reverse();
            selection.compacted = Some((marker.to_owned(), history.clone()));
            history
        }
        let mut next = Some(head.checkpoint_id.clone());
        let mut marker_id = marker.id.clone();
        let mut history = vec![];
        let mut seen = std::collections::HashSet::new();
        while let Some(id) = next {
            if !seen.insert(id.clone()) {
                return Err(Error::protocol("compacted display history contains cycle"));
            }
            let point = self
                .backend
                .restore(RestoreTarget::Checkpoint { checkpoint_id: id })
                .await?;
            next = point.parent;
            let previous = point.checkpoint.recover.context.compaction.as_ref();
            if previous.is_some_and(|previous| previous.id == marker_id) {
                continue;
            }
            let previous_id = previous.map(|previous| previous.id.clone());
            history.push(point.checkpoint);
            if let Some((cached_marker, cached)) = &selection.compacted
                && previous_id.as_ref() == Some(cached_marker)
            {
                let mut combined = cached.clone();
                history.reverse();
                combined.extend(history);
                selection.compacted = Some((marker.id.clone(), combined.clone()));
                return Ok(combined);
            }
            let Some(previous_id) = previous_id else {
                return Ok(finish(&mut selection, &marker.id, history));
            };
            marker_id = previous_id;
        }
        Ok(finish(&mut selection, &marker.id, history))
    }
    /// Read audit anchors at the newest selected checkpoint for requested epochs.
    /// Parent traversal uses the existing verified backend and never moves HEAD.
    /// This optional usage evidence has independent ancestry/byte bounds; callers
    /// retain readable history and unknown usage when it cannot be resolved.
    pub async fn display_request_heads(
        &self,
        epochs: &[u64],
    ) -> Result<Vec<(u64, Option<String>)>, Error> {
        let witness = self.display_witness().await;
        let mut wanted: std::collections::BTreeSet<_> = epochs.iter().copied().collect();
        let Some(cursor) = witness.cursor.clone().filter(|_| !wanted.is_empty()) else {
            return Ok(wanted.into_iter().map(|epoch| (epoch, None)).collect());
        };
        let mut next = Some(cursor.checkpoint_id);
        let mut seen = std::collections::HashSet::new();
        let mut heads = vec![];
        while !wanted.is_empty() {
            let Some(id) = next else { break };
            if !seen.insert(id.clone()) {
                return Err(Error::protocol("display audit ancestry contains cycle"));
            }
            let point = self
                .backend
                .restore(RestoreTarget::Checkpoint { checkpoint_id: id })
                .await?;
            let epoch = point.checkpoint.recover.state.epoch_id;
            if wanted.remove(&epoch) {
                heads.push((epoch, point.checkpoint.request_head));
            }
            next = point.parent;
        }
        if self.display_witness().await != witness {
            return Err(Error::Busy);
        }
        heads.extend(wanted.into_iter().map(|epoch| (epoch, None)));
        Ok(heads)
    }
    pub async fn display_witness(&self) -> DisplayWitness {
        let selection = self.selection.lock().await;
        DisplayWitness {
            lineage: selection.lineage.clone(),
            cursor: selection.head.clone(),
        }
    }
    /// A projection may omit synthetic receipts only with this exact selected
    /// cursor's runtime proof. Open/recovery never invents legacy provenance.
    pub async fn display_projection(
        &self,
        expected: &JournalCursor,
    ) -> Option<(DisplayWitness, Option<AdmissionCheckpoint>)> {
        let selection = self.selection.lock().await;
        if selection.head.as_ref() != Some(expected) {
            return None;
        }
        Some((
            DisplayWitness {
                lineage: selection.lineage.clone(),
                cursor: selection.head.clone(),
            },
            selection.display_admission.clone(),
        ))
    }
    pub async fn cursor(&self) -> Option<JournalCursor> {
        self.selection.lock().await.head.clone()
    }
    /// Read and retain a proposed conversation selection without moving the head.
    /// Pass the unchanged value to Session recovery, whose Journal::recovered call
    /// verifies and commits it; cancel_pending abandons the proposal.
    pub async fn prepare_travel(&self, via: Travel) -> Result<Recover, Error> {
        Ok(self.prepare_travel_plan(via).await?.recover)
    }

    pub async fn prepare_travel_plan(&self, via: Travel) -> Result<TravelPlan, Error> {
        let _checkpoint = self.task_checkpoint.lock().await;
        let mut selection = self.selection.lock().await;
        if selection.pending.is_some() {
            return Err(Error::Busy);
        }
        let ledger = self.backend.load_mutation_ledger().await?;
        if ledger
            .as_ref()
            .is_some_and(|ledger| ledger.travel_failure.is_some())
        {
            return Err(Error::config(
                "history travel is disabled until unresolved file effects are addressed",
            ));
        }
        let expected = selection
            .head
            .clone()
            .ok_or_else(|| Error::config("journal has no head"))?;
        let point = if via == Travel::Undo {
            let checkpoint_id = self
                .backend
                .navigation_target(expected.clone(), Travel::Undo)
                .await?
                .ok_or_else(|| Error::config("journal target does not exist"))?;
            self.backend
                .restore(RestoreTarget::Checkpoint { checkpoint_id })
                .await?
        } else {
            self.backend.travel(expected.clone(), via.clone()).await?
        };
        let via = if via == Travel::Undo {
            Travel::UndoTo {
                checkpoint_id: point.cursor.checkpoint_id.clone(),
            }
        } else {
            via
        };
        let barriers: std::collections::BTreeSet<String> = ledger
            .map(|ledger| ledger.irreversible_barriers.into_iter().collect())
            .unwrap_or_default();
        let (direction, mutations, crosses_barrier) = match &via {
            Travel::Undo | Travel::UndoTo { .. } => {
                let (mutations, crosses) = self
                    .backend
                    .collect_mutations(
                        &expected.checkpoint_id,
                        &point.cursor.checkpoint_id,
                        &expected.session_id,
                        &barriers,
                    )
                    .await?;
                (MutationDirection::Undo, mutations, crosses)
            }
            Travel::Redo => {
                let (mutations, crosses) = self
                    .backend
                    .collect_mutations(
                        &point.cursor.checkpoint_id,
                        &expected.checkpoint_id,
                        &expected.session_id,
                        &barriers,
                    )
                    .await?;
                (MutationDirection::Redo, mutations, crosses)
            }
            Travel::To { .. } => (MutationDirection::Redo, Vec::new(), false),
        };
        if crosses_barrier {
            return Err(Error::config(
                "history travel cannot cross an unverified file mutation barrier",
            ));
        }
        let recover = point.checkpoint.recover;
        let recover_hash = content_hash(&recover)?;
        let target = point.cursor.clone();
        selection.pending = Some(Pending {
            settled: tokio::sync::watch::Sender::new(()),
            operation_id: None,
            expected: expected.clone(),
            target: target.clone(),
            request_head: point.checkpoint.request_head,
            model_selection: point.checkpoint.model_selection,
            route_witness: point.checkpoint.route_witness,
            recover_hash,
            via,
        });
        Ok(TravelPlan {
            recover,
            direction,
            expected,
            target,
            mutations,
            crosses_barrier,
        })
    }
    pub async fn bind_travel(&self, operation_id: uuid::Uuid) -> Result<TravelCommit, Error> {
        let mut selection = self.selection.lock().await;
        let pending = selection
            .pending
            .as_mut()
            .ok_or_else(|| Error::protocol("recovery has no prepared creator head"))?;
        if pending.operation_id.is_some() {
            return Err(Error::Busy);
        }
        let witness = TravelCommit {
            operation_id,
            expected: pending.expected.clone(),
            target: pending.target.clone(),
            travel: pending.via.clone(),
        };
        witness.validate(&self.session_id)?;
        pending.operation_id = Some(operation_id);
        Ok(witness)
    }

    pub async fn last_travel(&self) -> Result<Option<TravelCommit>, Error> {
        let result = self.backend.last_travel().await?;
        if let Some(witness) = &result {
            witness.validate(&self.session_id)?;
        }
        Ok(result)
    }

    pub async fn cancel_pending(&self) {
        self.selection.lock().await.pending = None;
    }
}
impl CreatorJournal {
    async fn commit_navigation(
        &self,
        recover: Recover,
        navigation_boundary: Option<microcrab_session::NavigationBoundary>,
        admission: Option<AdmissionCheckpoint>,
        mutations: Vec<AgentMutationRecord>,
    ) -> Result<(), Error> {
        recover.validate()?;
        for mutation in &mutations {
            mutation.validate()?;
        }
        let admitted_len = match &admission {
            Some(proof) => proof.validate(&recover)?,
            None => recover.context.items.len(),
        };
        let admitted_prefix = admission.as_ref().map(AdmissionCheckpoint::prefix_items);
        let journal = self.clone();
        tokio::spawn(async move {
            let mut selection = journal.selection.lock().await;
            if selection.pending.is_some() {
                return Err(Error::Busy);
            }
            let request_head = journal
                .anchor
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .request_head
                .clone();
            let display_epoch = recover.state.epoch_id;
            let display_baseline_generation = recover.context.baseline_generation;
            let previous = selection.display_prefix.as_ref();
            let items = &recover.context.items;
            let extends = previous.is_none_or(|prev| {
                prev.len() <= admitted_len
                    && admitted_prefix.as_ref().map_or_else(
                        || {
                            items.certified_suffix_after(prev).is_some()
                                || (items.shared_tails(prev).is_none()
                                    && items[..admitted_len].starts_with(prev))
                        },
                        |prefix| prefix.certified_suffix_after(prev).is_some(),
                    )
            });
            let display_prefix = admitted_prefix.clone().unwrap_or_else(|| items.clone());
            let marker = recover
                .context
                .compaction
                .as_ref()
                .map(|marker| marker.id.clone());
            if admission.is_some()
                && selection.display_epoch == Some(display_epoch)
                && selection.display_baseline_generation == Some(display_baseline_generation)
                && selection.display_marker == marker
                && previous
                    .as_ref()
                    .is_some_and(|items| items.len() > admitted_len)
            {
                return Err(Error::protocol(
                    "admission prefix retracts previously certified display items",
                ));
            }
            let model_selection = selection
                .prepared_model_selection
                .clone()
                .or_else(|| selection.model_selection.clone());
            let route_witness = selection
                .prepared_route_witness
                .clone()
                .unwrap_or_else(|| selection.route_witness.clone());
            let checkpoint = CreatorEnvelope {
                session_id: journal.session_id.clone(),
                recover,
                request_head,
                model_selection: model_selection.clone(),
                route_witness: route_witness.clone(),
                navigation_boundary,
            };
            // The backend checks identical observation flushes against its current
            // representation. Restoring and encoding the previous checkpoint here
            // would traverse every old item on an ordinary Internal commit.
            let cursor = journal
                .backend
                .commit_with_mutations(selection.head.clone(), checkpoint, mutations)
                .await?;
            selection.model_selection = model_selection;
            selection.route_witness = route_witness;
            selection.prepared_model_selection = None;
            selection.prepared_route_witness = None;
            let new_checkpoint = selection.head.as_ref() != Some(&cursor);
            if new_checkpoint {
                // A new node points at the previous head and clears redo. The
                // backend preserves redo for identical commits returning old head.
                selection.availability = if navigation_boundary
                    == Some(microcrab_session::NavigationBoundary::EpochInitial)
                {
                    None
                } else {
                    Some(HistoryAvailable {
                        undo: selection.head.is_some(),
                        redo: false,
                    })
                };
            }
            // Ordinary commits extend this exact selected ancestry. A changed
            // marker may reuse the prior prefix after verifying its transition;
            // recovered() always invalidates on every branch/head selection.
            if marker.is_none() {
                selection.compacted = None;
            }
            if !extends
                || selection
                    .display_epoch
                    .is_some_and(|epoch| epoch != display_epoch)
                || selection
                    .display_baseline_generation
                    .is_some_and(|generation| generation != display_baseline_generation)
                || selection.display_marker != marker
            {
                selection.lineage = uuid::Uuid::new_v4().to_string();
            }
            selection.display_admission = admission;
            selection.display_prefix = Some(display_prefix);
            selection.display_epoch = Some(display_epoch);
            selection.display_baseline_generation = Some(display_baseline_generation);
            selection.display_marker = marker;
            selection.head = Some(cursor.clone());
            journal.acknowledge(&cursor, &selection.lineage);
            if new_checkpoint {
                let observer = journal
                    .commit_observer
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                if let Some(observer) = observer {
                    observer.committed(&cursor).await;
                }
            }
            Ok(())
        })
        .await
        .map_err(|error| {
            Error::protocol_with_private_reason(
                "journal commit worker failed",
                format!("journal commit worker: {error}"),
            )
        })?
    }
}
#[async_trait::async_trait]
impl Journal for CreatorJournal {
    async fn reserve_task_checkpoint(&self) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        loop {
            // Both preparation paths take this gate before the selection lock.
            // A second proposal can start while we wake, so recheck each time.
            let guard = self.task_checkpoint.clone().lock_owned().await;
            let pending = self
                .selection
                .lock()
                .await
                .pending
                .as_ref()
                .map(|proposal| proposal.settled.subscribe());
            let Some(mut pending) = pending else {
                return Some(guard);
            };
            drop(guard);
            let _ = pending.changed().await;
        }
    }

    fn supports_file_versions(&self) -> bool {
        true
    }
    async fn load_file_versions(
        &self,
        session: &str,
    ) -> Result<Option<file_versions::FileVersions>, Error> {
        self.read_file_versions(session).await
    }
    async fn commit_file_versions(
        &self,
        session: &str,
        next: file_versions::FileVersions,
    ) -> Result<(), Error> {
        self.store_file_versions(session, next).await
    }
    fn supports_communication(&self) -> bool {
        true
    }
    async fn commit_communication(
        &self,
        agent_id: &microcrab_session::state::communication::AgentId,
        inbox: microcrab_session::state::communication::inbox::DurableInbox,
    ) -> Result<(), Error> {
        self.store_inbox(agent_id, inbox).await
    }
    fn supports_communication_delta(&self) -> bool {
        true
    }
    async fn commit_communication_delta(
        &self,
        agent_id: &microcrab_session::state::communication::AgentId,
        delta: microcrab_session::state::communication::inbox::InboxDelta,
    ) -> Result<(), Error> {
        self.store_inbox_delta(agent_id, delta).await
    }
    async fn load_communication_op(
        &self,
        agent_id: &microcrab_session::state::communication::AgentId,
        operation_id: &str,
    ) -> Result<Option<microcrab_session::state::communication::inbox::OperationReceipt>, Error> {
        self.read_inbox_op(agent_id, operation_id).await
    }
    async fn load_communication(
        &self,
        agent_id: &microcrab_session::state::communication::AgentId,
    ) -> Result<Option<microcrab_session::state::communication::inbox::DurableInbox>, Error> {
        self.read_inbox(agent_id).await
    }
    fn supports_mutations(&self) -> bool {
        true
    }
    async fn load_mutation_ledger(&self, session: &str) -> Result<Option<MutationLedger>, Error> {
        self.read_mutation_ledger(session).await
    }
    async fn commit_mutation_ledger(
        &self,
        session: &str,
        next: MutationLedger,
    ) -> Result<(), Error> {
        self.store_mutation_ledger(session, next).await?;
        self.selection.lock().await.availability = None;
        Ok(())
    }
    async fn reserve_evidence(&self, session: &str, bytes: u64) -> Result<(), Error> {
        if session != self.session_id {
            return Err(Error::config("mutation evidence Session identity mismatch"));
        }
        self.backend.reserve_evidence(bytes).await
    }
    async fn put_evidence(&self, session: &str, data: Vec<u8>) -> Result<EvidenceRef, Error> {
        if session != self.session_id {
            return Err(Error::config("mutation evidence Session identity mismatch"));
        }
        self.backend.put_evidence(data).await
    }
    async fn get_evidence(&self, session: &str, sha256: &str) -> Result<Vec<u8>, Error> {
        if session != self.session_id {
            return Err(Error::config("mutation evidence Session identity mismatch"));
        }
        self.backend.get_evidence(sha256).await
    }
    async fn verify_evidence(&self, session: &str, refs: &[EvidenceRef]) -> Result<(), Error> {
        if session != self.session_id {
            return Err(Error::config("mutation evidence Session identity mismatch"));
        }
        self.backend.verify_evidence(refs).await
    }
    async fn commit(&self, recover: Recover) -> Result<(), Error> {
        self.commit_navigation(
            recover,
            Some(microcrab_session::NavigationBoundary::Internal),
            None,
            Vec::new(),
        )
        .await
    }
    async fn commit_admission(
        &self,
        recover: Recover,
        admission: AdmissionCheckpoint,
    ) -> Result<(), Error> {
        self.commit_navigation(
            recover,
            Some(microcrab_session::NavigationBoundary::Internal),
            Some(admission),
            Vec::new(),
        )
        .await
    }
    async fn commit_boundary(
        &self,
        recover: Recover,
        boundary: microcrab_session::NavigationBoundary,
    ) -> Result<(), Error> {
        self.commit_navigation(recover, Some(boundary), None, Vec::new())
            .await
    }
    async fn commit_with_mutations(
        &self,
        recover: Recover,
        boundary: Option<microcrab_session::NavigationBoundary>,
        mutations: Vec<AgentMutationRecord>,
    ) -> Result<(), Error> {
        self.commit_navigation(
            recover,
            Some(boundary.unwrap_or(microcrab_session::NavigationBoundary::Internal)),
            None,
            mutations,
        )
        .await
    }
    async fn has_selected_history(&self) -> bool {
        self.selection.lock().await.head.is_some()
    }
    async fn recovered(&self, recover: Recover) -> Result<(), Error> {
        recover.validate()?;
        let mut selection = self.selection.lock().await;
        let pending = selection
            .pending
            .take()
            .ok_or_else(|| Error::Protocol("recovery has no prepared creator head".into()))?;
        if content_hash(&recover)? != pending.recover_hash {
            return Err(Error::Protocol(
                "recovery differs from prepared creator target".into(),
            ));
        }

        let cursor = match pending.operation_id {
            Some(operation_id) => {
                self.backend
                    .commit_travel(TravelCommit {
                        operation_id,
                        expected: pending.expected,
                        target: pending.target,
                        travel: pending.via,
                    })
                    .await?
            }
            None => {
                self.backend
                    .move_head(pending.expected, pending.target, pending.via)
                    .await?
            }
        };
        let lineage = uuid::Uuid::new_v4().to_string();
        *self
            .anchor
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = AuditAnchor {
            display_lineage: lineage.clone(),
            history_head: Some(cursor.checkpoint_id.clone()),
            request_head: pending.request_head,
        };
        selection.lineage = lineage;
        selection.display_admission = None;
        selection.display_prefix = Some(recover.context.items.clone());
        selection.display_epoch = Some(recover.state.epoch_id);
        selection.display_baseline_generation = Some(recover.context.baseline_generation);
        selection.display_marker = recover
            .context
            .compaction
            .as_ref()
            .map(|marker| marker.id.clone());
        selection.head = Some(cursor);
        selection.model_selection = pending.model_selection;
        selection.route_witness = pending.route_witness;
        selection.prepared_model_selection = None;
        selection.prepared_route_witness = None;
        selection.compacted = None;
        // Even To(current) changes redo metadata while preserving cursor equality.
        selection.availability = None;
        Ok(())
    }
    async fn close(&self) -> Result<(), Error> {
        let _selection = self.selection.lock().await;
        self.backend.close().await
    }
}
