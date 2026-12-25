//! Journal, evidence, and recovery reads and two-phase prepares for `RuntimeStateKernel`.

use super::{ContentOp, PreparedCommit, RuntimeDelta, RuntimeStateKernel, session_pair_key};
use crate::ir::types::*;

impl RuntimeStateKernel {
    pub fn get_journal_head(
        &self,
        owner: &OwnerScope,
        session_id: &str,
    ) -> StoreResult<Option<JournalHeadEntry>> {
        Ok(self
            .journal_heads
            .get(&session_pair_key(&owner.owner, session_id))
            .cloned())
    }

    pub fn get_node(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        node: Digest32,
    ) -> StoreResult<Option<HistoryNodeEntry>> {
        Ok(self
            .history_nodes
            .get(&format!("{}\0{session_id}\0{}", owner.owner, node.to_hex()))
            .cloned())
    }

    pub fn get_commit_witness(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        commit_id: &str,
    ) -> StoreResult<Option<JournalCommitWitness>> {
        Ok(self
            .journal_commits
            .get(&format!("{}\0{session_id}\0{commit_id}", owner.owner))
            .cloned())
    }

    pub fn get_redo_stack(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        limit: usize,
    ) -> StoreResult<Vec<Digest32>> {
        let mut out = Vec::new();
        let mut cursor = self
            .journal_heads
            .get(&session_pair_key(&owner.owner, session_id))
            .and_then(|h| h.redo_top);
        while let Some(node) = cursor {
            if out.len() >= limit {
                break;
            }
            out.push(node);
            cursor = self
                .redo_links
                .get(&format!("{}\0{session_id}\0{}", owner.owner, node.to_hex()))
                .copied()
                .flatten();
        }
        Ok(out)
    }

    pub fn prepare_commit_history(
        &self,
        commit: HistoryCommit,
    ) -> StoreResult<PreparedCommit<(JournalHeadEntry, JournalCommitWitness)>> {
        commit.validate_input()?;
        self.check_live(&commit.owner, &commit.session_id, true)?;
        let hk = session_pair_key(&commit.owner, &commit.session_id);
        let wk = format!("{hk}\0{}", commit.commit_id);
        if let Some(existing) = self.journal_commits.get(&wk) {
            existing.verify_replay(&commit)?;
            let head = self
                .journal_heads
                .get(&hk)
                .cloned()
                .ok_or_else(|| StoreError::Corrupt("witness present without head".into()))?;
            return Ok(PreparedCommit::replayed((head, existing.clone())));
        }
        if let Some(op_id) = &commit.op_id {
            let op_step_key = (
                commit.owner.clone(),
                commit.session_id.clone(),
                op_id.clone(),
                commit.step,
            );
            if self.journal_commit_by_op.contains_key(&op_step_key) {
                return Err(StoreError::Conflict(
                    "op/step already committed under a different commit_id".into(),
                ));
            }
        }

        let prior_head = self.journal_heads.get(&hk);
        let before_rev = prior_head.map_or(0, |h| h.rev);
        let prior_selected = prior_head.and_then(|h| h.selected);
        if before_rev != commit.expected_rev || prior_selected != commit.expected_selected {
            return Err(StoreError::Conflict(format!(
                "head fence/ABA mismatch: expected rev {} / {:?}, actual rev {} / {:?}",
                commit.expected_rev, commit.expected_selected, before_rev, prior_selected
            )));
        }

        let mut row_writes = WriteCounts::zero();
        let mut content_ops = Vec::new();
        let mut deltas = Vec::new();
        let nk = format!("{hk}\0{}", commit.node.node.to_hex());
        if !self.history_nodes.contains_key(&nk) {
            if let Some(parent) = commit.node.parent_node {
                let pkey = format!("{hk}\0{}", parent.to_hex());
                if !self.history_nodes.contains_key(&pkey) {
                    return Err(StoreError::Conflict(
                        "parent history node missing in scope".into(),
                    ));
                }
            }
            if Digest32::of_bytes(&commit.payload_bytes) != commit.node.payload {
                return Err(StoreError::Corrupt(
                    "history node payload digest mismatch".into(),
                ));
            }
            let domain = ContentDomain::Session {
                owner: commit.owner.clone(),
                session_id: commit.session_id.clone(),
            };
            for segment in commit.segments {
                content_ops.push(ContentOp::Put {
                    domain: domain.clone(),
                    bytes: segment,
                });
            }
            content_ops.push(ContentOp::Put {
                domain,
                bytes: commit.payload_bytes,
            });
            deltas.push(RuntimeDelta::HistoryNode(commit.node.clone()));
            row_writes.rows_inserted += 1;
        }

        let cur_top = prior_head.and_then(|h| h.redo_top);
        let cur_depth = prior_head.map_or(0, |h| h.redo_depth);
        let (redo_top, redo_depth) = match commit.redo_update {
            RedoUpdate::Keep => (cur_top, cur_depth),
            RedoUpdate::Clear => (None, 0),
            RedoUpdate::Push(node) => {
                deltas.push(RuntimeDelta::RedoLink {
                    key: format!("{hk}\0{}", node.to_hex()),
                    prev: cur_top,
                });
                (Some(node), cur_depth + 1)
            }
            RedoUpdate::Pop => {
                if let Some(top) = cur_top {
                    let prev = self
                        .redo_links
                        .get(&format!("{hk}\0{}", top.to_hex()))
                        .copied()
                        .flatten();
                    (prev, cur_depth.saturating_sub(1))
                } else {
                    (None, 0)
                }
            }
        };

        let after_rev = before_rev + 1;
        let witness = JournalCommitWitness {
            owner: commit.owner.clone(),
            session_id: commit.session_id.clone(),
            commit_id: commit.commit_id.clone(),
            op_id: commit.op_id,
            step: commit.step,
            input_hash: commit.input_hash,
            before_rev,
            after_rev,
            prior: prior_selected,
            target: commit.node.node,
            action: commit.action,
            travel: commit.travel,
        };
        let next_head = JournalHeadEntry {
            owner: commit.owner,
            session_id: commit.session_id,
            rev: after_rev,
            selected: Some(commit.node.node),
            redo_top,
            redo_depth,
            witness: if witness.travel.is_some() {
                Some(commit.commit_id)
            } else {
                prior_head.and_then(|h| h.witness.clone())
            },
        };
        deltas.push(RuntimeDelta::JournalCommit(witness.clone()));
        deltas.push(RuntimeDelta::JournalHead(next_head.clone()));
        row_writes.rows_inserted += 1 + u64::from(prior_head.is_none());
        row_writes.rows_updated += u64::from(prior_head.is_some());
        Ok(PreparedCommit {
            value: (next_head, witness),
            replayed: false,
            row_writes,
            content_ops,
            deltas,
        })
    }

    pub fn prepare_put_evidence(
        &self,
        evidence: EvidenceSlotRef,
        bytes: &[u8],
    ) -> StoreResult<PreparedCommit<EvidenceSlotRef>> {
        self.check_live(&evidence.owner, &evidence.session_id, true)?;
        let key = format!(
            "{}\0{}\0{:?}\0{}\0{}",
            evidence.owner,
            evidence.session_id,
            evidence.source_kind,
            evidence.source_id,
            evidence.slot
        );
        let existing = self.evidence.get(&key).map(|e| (e.digest, e.length));
        if evidence.validate_put(bytes, existing)? {
            return Ok(PreparedCommit::replayed(evidence));
        }
        let domain = ContentDomain::Session {
            owner: evidence.owner.clone(),
            session_id: evidence.session_id.clone(),
        };
        Ok(PreparedCommit {
            value: evidence.clone(),
            replayed: false,
            row_writes: WriteCounts {
                rows_inserted: 1,
                ..WriteCounts::zero()
            },
            content_ops: vec![ContentOp::Put {
                domain,
                bytes: bytes.to_vec(),
            }],
            deltas: vec![RuntimeDelta::Evidence(evidence)],
        })
    }

    pub fn get_evidence(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        source_kind: EvidenceSourceKind,
        source_id: &str,
        slot: &str,
    ) -> StoreResult<Option<EvidenceSlotRef>> {
        let k = format!(
            "{}\0{session_id}\0{source_kind:?}\0{source_id}\0{slot}",
            owner.owner
        );
        Ok(self.evidence.get(&k).cloned())
    }

    pub fn get_latest_travel_intent(
        &self,
        owner: &OwnerScope,
        session_id: &str,
    ) -> StoreResult<Option<TravelIntent>> {
        let prefix = format!("{}\0{session_id}\0", owner.owner);
        let latest = self
            .journal_commits
            .range(prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&prefix))
            .filter(|(_, w)| w.travel.is_some())
            .max_by_key(|(_, w)| w.after_rev)
            .and_then(|(_, w)| w.travel.clone());
        Ok(latest)
    }

    pub fn read_recovery(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        include_versions: bool,
    ) -> StoreResult<Option<RecoveryRead>> {
        let sk = session_pair_key(&owner.owner, session_id);
        let Some(state) = self.mutation_states.get(&sk).cloned() else {
            return Ok(None);
        };
        let prefix = format!("{sk}\0");
        let mut data = RecoveryRead {
            state,
            barriers: Vec::new(),
            versions: Vec::new(),
        };
        if include_versions {
            for (_, row) in self
                .file_versions
                .range(prefix.clone()..)
                .take_while(|(k, _)| k.starts_with(&prefix))
            {
                data.versions.push((row.alias.clone(), row.entry));
            }
        } else {
            for (_, row) in self
                .mutation_barriers
                .range(prefix.clone()..)
                .take_while(|(k, _)| k.starts_with(&prefix))
            {
                data.barriers.push((row.seq, row.barrier.clone()));
            }
        }
        Ok(Some(data))
    }

    pub fn prepare_write_recovery(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        update: RecoveryWrite,
    ) -> StoreResult<PreparedCommit<()>> {
        self.check_live(&owner.owner, session_id, true)?;
        let domain = ContentDomain::Session {
            owner: owner.owner.clone(),
            session_id: session_id.to_owned(),
        };
        let sk = session_pair_key(&owner.owner, session_id);
        let prior = self.mutation_states.get(&sk).cloned();
        let (delta, mut bodies) = prepare_recovery_write(
            &owner.owner,
            session_id,
            prior,
            update,
            Digest32::of_bytes(&[]),
        )?;
        if delta.state.rev == 0 && delta.state.version_rev == 1 {
            bodies.push(Vec::new());
        }
        let content_ops = bodies
            .into_iter()
            .map(|bytes| ContentOp::Put {
                domain: domain.clone(),
                bytes,
            })
            .collect();
        let mut deltas = Vec::with_capacity(1 + delta.versions.len() + delta.barriers.len());
        deltas.push(RuntimeDelta::MutationState(delta.state));
        deltas.extend(delta.versions.into_iter().map(RuntimeDelta::FileVersion));
        deltas.extend(
            delta
                .barriers
                .into_iter()
                .map(RuntimeDelta::MutationBarrier),
        );
        Ok(PreparedCommit {
            value: (),
            replayed: false,
            row_writes: WriteCounts {
                rows_updated: 1,
                rows_inserted: deltas.len().saturating_sub(1) as u64,
                ..WriteCounts::zero()
            },
            content_ops,
            deltas,
        })
    }
}
