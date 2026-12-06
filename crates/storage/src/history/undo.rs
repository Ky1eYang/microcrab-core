//! Resolve one user-input boundary on the selected immutable ancestry. Preparation
//! holds the selection lock but never publishes; Session recovery owns publication.
use super::*;
use microcrab_session::context::{ContentItem, ContextSnapshot};
use microcrab_session::runtime::journal::MutationDirection;

impl CreatorJournal {
    /// Resolve an exact persisted input index. Existing callers retain this port;
    /// callers holding live Context should use the fully anchored mapping variant.
    pub async fn prepare_undo_input(
        &self,
        expected: JournalCursor,
        index: usize,
        input: &ContentItem,
    ) -> Result<Recover, Error> {
        Ok(self
            .prepare_undo_input_checked(expected, None, index, input)
            .await?
            .recover)
    }

    /// Stage a whole-input Undo after proving the live conversation corresponds to
    /// the expected immutable source. Raw State indices can change during recovery;
    /// exact ordered semantic anchors supply the input ordinal and identity.
    pub async fn prepare_undo_input_from_context(
        &self,
        expected: JournalCursor,
        live: &ContextSnapshot,
        index: usize,
        input: &ContentItem,
    ) -> Result<Recover, Error> {
        Ok(self
            .prepare_undo_input_checked(expected, Some(live), index, input)
            .await?
            .recover)
    }

    pub async fn prepare_undo_input_plan_from_context(
        &self,
        expected: JournalCursor,
        live: &ContextSnapshot,
        index: usize,
        input: &ContentItem,
    ) -> Result<TravelPlan, Error> {
        self.prepare_undo_input_checked(expected, Some(live), index, input)
            .await
    }

    async fn prepare_undo_input_checked(
        &self,
        expected: JournalCursor,
        live: Option<&ContextSnapshot>,
        index: usize,
        input: &ContentItem,
    ) -> Result<TravelPlan, Error> {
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
        if selection.head.as_ref() != Some(&expected) {
            return Err(Error::Protocol("journal cursor conflict".into()));
        }
        let source = self
            .backend
            .restore(RestoreTarget::Checkpoint {
                checkpoint_id: expected.checkpoint_id.clone(),
            })
            .await?;
        let source_context = &source.checkpoint.recover.context;
        let index =
            source_context.undo_input_index(live.unwrap_or(source_context), index, input)?;
        #[cfg(any(feature = "storage-file", feature = "storage-sqlite"))]
        let baseline = super::incremental::UndoBaseline::from(source_context);
        let mut next = source.parent;
        let mut seen = std::collections::HashSet::from([expected.checkpoint_id.clone()]);
        while let Some(id) = next {
            if !seen.insert(id.clone()) {
                return Err(Error::protocol("undo input ancestry cycle"));
            }
            #[cfg(any(feature = "storage-file", feature = "storage-sqlite"))]
            {
                use super::incremental::InputBoundary;
                let (boundary, _read) = match self.backend.as_ref() {
                    Backend::Memory(_) => (InputBoundary::Inspect, 0),
                    #[cfg(feature = "storage-file")]
                    Backend::Disk(backend) => {
                        backend
                            .input_boundary(
                                expected.session_id.clone(),
                                id.clone(),
                                baseline.clone(),
                                usize::MAX,
                            )
                            .await?
                    }
                    #[cfg(feature = "storage-sqlite")]
                    Backend::Sqlite(backend) => {
                        backend
                            .input_boundary(id.clone(), baseline.clone(), usize::MAX)
                            .await?
                    }
                };
                if let InputBoundary::Skip { parent } = boundary {
                    next = parent;
                    continue;
                }
            }
            let point = self
                .backend
                .restore(RestoreTarget::Checkpoint { checkpoint_id: id })
                .await?;
            let recover = point.checkpoint.recover;
            // A repeated summary may reuse its marker. Generation and retired-call
            // provenance form an independent barrier and must stop traversal.
            if !recover.context.same_undo_baseline(source_context) {
                return Err(Error::config("undo input crosses a compaction baseline"));
            }
            if !matches!(
                point.checkpoint.navigation_boundary,
                Some(microcrab_session::NavigationBoundary::Internal)
            ) && recover.continuation.is_none()
                && recover
                    .context
                    .undo_boundary_matches(source_context, index)?
            {
                let barriers: std::collections::BTreeSet<String> = ledger
                    .map(|ledger| ledger.irreversible_barriers.into_iter().collect())
                    .unwrap_or_default();
                let (mutations, crosses_barrier) = self
                    .backend
                    .collect_mutations(
                        &expected.checkpoint_id,
                        &point.cursor.checkpoint_id,
                        &expected.session_id,
                        &barriers,
                    )
                    .await?;
                if crosses_barrier {
                    return Err(Error::config(
                        "undo input cannot cross an unverified file mutation barrier",
                    ));
                }
                let recover_hash = content_hash(&recover)?;
                let target = point.cursor.clone();
                selection.pending = Some(Pending {
                    operation_id: None,
                    expected: expected.clone(),
                    via: Travel::UndoTo {
                        checkpoint_id: target.checkpoint_id.clone(),
                    },
                    target: target.clone(),
                    request_head: point.checkpoint.request_head,
                    model_selection: point.checkpoint.model_selection,
                    route_witness: point.checkpoint.route_witness,
                    recover_hash,
                });
                return Ok(TravelPlan {
                    recover,
                    direction: MutationDirection::Undo,
                    expected,
                    target,
                    mutations,
                    crosses_barrier,
                });
            }
            next = point.parent;
        }
        Err(Error::config(
            "undo input boundary is unavailable: no certified same-epoch ancestor",
        ))
    }
}
