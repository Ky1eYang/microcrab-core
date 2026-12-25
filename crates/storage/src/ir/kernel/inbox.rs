//! Inbox reads and two-phase prepares for `RuntimeStateKernel`.

use super::{ContentOp, PreparedCommit, RuntimeDelta, RuntimeStateKernel, session_pair_key};
use crate::ir::types::*;
use std::collections::HashSet;

impl RuntimeStateKernel {
    pub fn prepare_init_agent(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        agent: String,
    ) -> StoreResult<PreparedCommit<InboxHeadEntry>> {
        self.check_live(&owner.owner, session_id, true)?;
        let hk = session_pair_key(&owner.owner, session_id);
        if let Some(existing) = self.inbox_heads.get(&hk) {
            if existing.agent != agent {
                return Err(StoreError::Conflict(
                    "inbox bound to different agent".into(),
                ));
            }
            return Ok(PreparedCommit::replayed(existing.clone()));
        }
        let head = InboxHeadEntry {
            owner: owner.owner.clone(),
            session_id: session_id.to_owned(),
            agent,
            rev: 0,
            next_ordinal: 1,
        };
        Ok(PreparedCommit {
            value: head.clone(),
            replayed: false,
            row_writes: WriteCounts {
                rows_inserted: 1,
                ..WriteCounts::zero()
            },
            content_ops: Vec::new(),
            deltas: vec![RuntimeDelta::InboxHead(head)],
        })
    }

    pub fn get_inbox_head(
        &self,
        owner: &OwnerScope,
        session_id: &str,
    ) -> StoreResult<Option<InboxHeadEntry>> {
        Ok(self
            .inbox_heads
            .get(&session_pair_key(&owner.owner, session_id))
            .cloned())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn prepare_admit_message(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        agent: &str,
        message_op: String,
        input_hash: Digest32,
        carrier_bytes: &[u8],
        dialogue_bytes: Option<Vec<u8>>,
    ) -> StoreResult<PreparedCommit<(InboxHeadEntry, InboxMessageEntry)>> {
        validate_id("message_op", &message_op)?;
        self.check_live(&owner.owner, session_id, true)?;
        let hk = session_pair_key(&owner.owner, session_id);
        let mk = format!("{hk}\0{message_op}");
        if let Some(existing) = self.inbox_messages.get(&mk) {
            if existing.input_hash != input_hash || existing.agent != agent {
                return Err(StoreError::Conflict(
                    "message_op already bound to different input or agent".into(),
                ));
            }
            let head = self
                .inbox_heads
                .get(&hk)
                .cloned()
                .ok_or_else(|| StoreError::Corrupt("missing inbox head".into()))?;
            return Ok(PreparedCommit::replayed((head, existing.clone())));
        }
        let mut head = self
            .inbox_heads
            .get(&hk)
            .cloned()
            .ok_or_else(|| StoreError::NotFound("inbox head not initialized".into()))?;
        if head.agent != agent {
            return Err(StoreError::Conflict("inbox agent mismatch".into()));
        }
        let carrier = Digest32::of_bytes(carrier_bytes);
        let domain = ContentDomain::Session {
            owner: owner.owner.clone(),
            session_id: session_id.to_owned(),
        };
        let ordinal = head.next_ordinal;
        head.next_ordinal += 1;
        head.rev += 1;
        let receipt_seq = self
            .inbox_index
            .get(&hk)
            .map_or(0, |index| index.max_seq)
            .checked_add(1)
            .ok_or_else(|| StoreError::Conflict("inbox receipt_seq overflow".into()))?;
        let msg = InboxMessageEntry {
            owner: owner.owner.clone(),
            session_id: session_id.to_owned(),
            agent: agent.to_owned(),
            message_op,
            ordinal,
            receipt_seq,
            input_hash,
            status: InboxStatus::Queued,
            carrier: Some(carrier),
            dialogue_bytes,
        };
        Ok(PreparedCommit {
            value: (head.clone(), msg.clone()),
            replayed: false,
            row_writes: WriteCounts {
                rows_inserted: 1,
                rows_updated: 1,
                ..WriteCounts::zero()
            },
            content_ops: vec![ContentOp::Put {
                domain,
                bytes: carrier_bytes.to_vec(),
            }],
            deltas: vec![
                RuntimeDelta::InboxHead(head),
                RuntimeDelta::InboxMessage(msg),
            ],
        })
    }

    pub fn prepare_consume_message(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        message_op: &str,
        expected_rev: u64,
    ) -> StoreResult<PreparedCommit<(InboxHeadEntry, InboxMessageEntry)>> {
        self.check_live(&owner.owner, session_id, true)?;
        let hk = session_pair_key(&owner.owner, session_id);
        let mk = format!("{hk}\0{message_op}");
        let mut msg = self
            .inbox_messages
            .get(&mk)
            .cloned()
            .ok_or_else(|| StoreError::NotFound(format!("message {message_op} not found")))?;
        let mut head = self
            .inbox_heads
            .get(&hk)
            .cloned()
            .ok_or_else(|| StoreError::Corrupt("missing inbox head".into()))?;
        if msg.status == InboxStatus::Consumed {
            return Ok(PreparedCommit::replayed((head, msg)));
        }
        if head.rev != expected_rev {
            return Err(StoreError::Conflict(format!(
                "stale inbox rev: expected {expected_rev}, actual {}",
                head.rev
            )));
        }
        msg.status = InboxStatus::Consumed;
        msg.carrier = None;
        head.rev += 1;
        Ok(PreparedCommit {
            value: (head.clone(), msg.clone()),
            replayed: false,
            row_writes: WriteCounts {
                rows_updated: 2,
                ..WriteCounts::zero()
            },
            content_ops: Vec::new(),
            deltas: vec![
                RuntimeDelta::InboxHead(head),
                RuntimeDelta::InboxMessage(msg),
            ],
        })
    }

    pub fn get_inbox_message(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        message_op: &str,
    ) -> StoreResult<Option<InboxMessageEntry>> {
        Ok(self
            .inbox_messages
            .get(&format!("{}\0{session_id}\0{message_op}", owner.owner))
            .cloned())
    }

    pub fn list_queued(
        &self,
        owner: &OwnerScope,
        session_id: &str,
    ) -> StoreResult<Vec<InboxMessageEntry>> {
        let hk = session_pair_key(&owner.owner, session_id);
        let Some(index) = self.inbox_index.get(&hk) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for key in &index.keys {
            if let Some(msg) = self.inbox_messages.get(key)
                && msg.status == InboxStatus::Queued
            {
                out.push(msg.clone());
            }
        }
        Ok(out)
    }

    pub fn list_inbox_messages(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        agent: &str,
        limit: Option<usize>,
    ) -> StoreResult<Vec<InboxMessageEntry>> {
        let hk = session_pair_key(&owner.owner, session_id);
        let Some(index) = self.inbox_index.get(&hk) else {
            return Ok(Vec::new());
        };
        if self
            .inbox_heads
            .get(&hk)
            .is_some_and(|head| head.agent != agent)
        {
            return Ok(Vec::new());
        }
        index
            .keys
            .iter()
            .take(limit.unwrap_or(usize::MAX))
            .map(|key| {
                let row = self
                    .inbox_messages
                    .get(key)
                    .ok_or_else(|| StoreError::Corrupt("missing indexed inbox message".into()))?;
                if row.owner != owner.owner || row.session_id != session_id || row.agent != agent {
                    return Err(StoreError::Corrupt("indexed inbox scope mismatch".into()));
                }
                Ok(row.clone())
            })
            .collect()
    }

    pub fn prepare_apply_inbox_batch(
        &self,
        batch: InboxBatchCommit,
    ) -> StoreResult<PreparedCommit<()>> {
        let next_db_ordinal = batch
            .next_ordinal
            .checked_add(1)
            .ok_or_else(|| StoreError::InvalidInput("inbox next_ordinal overflow".into()))?;
        let mut seen_ops = HashSet::with_capacity(batch.rows.len());
        let mut seen_ords = HashSet::with_capacity(batch.rows.len());
        for row in &batch.rows {
            validate_id("message_op", &row.message_op)?;
            if row.ordinal == 0
                || row.ordinal > batch.next_ordinal
                || !seen_ops.insert(row.message_op.as_str())
                || !seen_ords.insert(row.ordinal)
            {
                return Err(StoreError::InvalidInput(
                    "invalid inbox batch receipt".into(),
                ));
            }
        }
        self.check_live(&batch.owner.owner, &batch.session_id, true)?;
        let hk = session_pair_key(&batch.owner.owner, &batch.session_id);
        let head = self.inbox_heads.get(&hk).cloned();
        if let Some(ref h) = head
            && h.agent != batch.agent
        {
            return Err(StoreError::DeniedScope("inbox agent mismatch".into()));
        }
        let prior_rev = head.as_ref().map_or(0, |h| h.rev);
        let prior_high_water = head
            .as_ref()
            .map_or(0, |h| h.next_ordinal.saturating_sub(1));
        let prefix = format!("{hk}\0");
        let db_count = self
            .inbox_index
            .get(&hk)
            .map_or(0, |index| index.keys.len());
        let is_idempotent_retry = match batch.expected_rev {
            Some(exp) => {
                if exp != prior_rev {
                    return Err(StoreError::Conflict("stale inbox rev".into()));
                }
                let expected_next = prior_rev
                    .checked_add(1)
                    .ok_or_else(|| StoreError::Conflict("inbox revision overflow".into()))?;
                if batch.next_rev != expected_next {
                    return Err(StoreError::Conflict("stale inbox rev".into()));
                }
                false
            }
            None if batch.next_rev == prior_rev => {
                if batch.next_ordinal != prior_high_water {
                    return Err(StoreError::Conflict("stale inbox ordinal".into()));
                }
                true
            }
            None => {
                let expected_next = prior_rev
                    .checked_add(1)
                    .ok_or_else(|| StoreError::Conflict("inbox revision overflow".into()))?;
                if batch.next_rev != expected_next {
                    return Err(StoreError::Conflict("stale inbox rev".into()));
                }
                false
            }
        };
        if batch.next_ordinal < prior_high_water {
            return Err(StoreError::Conflict(
                "communication ordinal cannot regress".into(),
            ));
        }
        let mut matched_existing = 0usize;
        let mut to_insert = Vec::new();
        let mut to_consume = Vec::new();
        for row in &batch.rows {
            let mk = format!("{prefix}{}", row.message_op);
            if let Some(prev) = self.inbox_messages.get(&mk) {
                matched_existing += 1;
                if prev.agent != batch.agent
                    || prev.ordinal != row.ordinal
                    || prev.input_hash != row.input_hash
                    || prev.dialogue_bytes != row.dialogue_bytes
                {
                    return Err(StoreError::Conflict(
                        "communication receipt cannot be replaced".into(),
                    ));
                }
                if prev.status == InboxStatus::Consumed && row.status == InboxStatus::Queued {
                    return Err(StoreError::Conflict(
                        "stale inbox cannot revert consumed message".into(),
                    ));
                }
                if prev.status == InboxStatus::Queued && row.status == InboxStatus::Consumed {
                    if is_idempotent_retry {
                        return Err(StoreError::Conflict("stale inbox rev".into()));
                    }
                    to_consume.push(prev.clone());
                }
            } else {
                if is_idempotent_retry {
                    return Err(StoreError::Conflict("stale inbox rev".into()));
                }
                if !batch.complete && row.status == InboxStatus::Consumed {
                    return Err(StoreError::Conflict(
                        "cannot consume missing communication receipt".into(),
                    ));
                }
                if row.ordinal <= prior_high_water {
                    return Err(StoreError::Conflict(
                        "new communication receipt must advance the arrival ordinal".into(),
                    ));
                }
                if row.status == InboxStatus::Queued && row.carrier_bytes.is_none() {
                    return Err(StoreError::InvalidInput(
                        "queued inbox message requires carrier payload".into(),
                    ));
                }
                to_insert.push(row);
            }
        }
        if batch.complete && matched_existing != db_count {
            return Err(StoreError::Conflict(
                "communication receipt cannot be forgotten".into(),
            ));
        }
        if !is_idempotent_retry && to_insert.is_empty() && batch.next_ordinal > prior_high_water {
            return Err(StoreError::Conflict(
                "communication ordinal cannot advance without a new receipt".into(),
            ));
        }
        let has_change =
            !to_insert.is_empty() || !to_consume.is_empty() || (head.is_none() && batch.complete);
        if is_idempotent_retry || !has_change {
            return Ok(PreparedCommit::replayed(()));
        }

        let domain = ContentDomain::Session {
            owner: batch.owner.owner.clone(),
            session_id: batch.session_id.clone(),
        };
        let mut content_ops = Vec::new();
        let mut deltas = Vec::with_capacity(1 + to_insert.len() + to_consume.len());
        deltas.push(RuntimeDelta::InboxHead(InboxHeadEntry {
            owner: batch.owner.owner.clone(),
            session_id: batch.session_id.clone(),
            agent: batch.agent.clone(),
            rev: batch.next_rev,
            next_ordinal: next_db_ordinal,
        }));
        let mut row_writes = WriteCounts {
            rows_inserted: u64::from(head.is_none()),
            rows_updated: u64::from(head.is_some()) + to_consume.len() as u64,
            ..WriteCounts::zero()
        };
        for mut prev in to_consume {
            prev.status = InboxStatus::Consumed;
            prev.carrier = None;
            deltas.push(RuntimeDelta::InboxMessage(prev));
        }
        let mut next_receipt_seq = if to_insert.is_empty() {
            0
        } else {
            to_insert.sort_by_key(|r| r.ordinal);
            self.inbox_index.get(&hk).map_or(0, |index| index.max_seq)
        };
        for row in to_insert {
            next_receipt_seq = next_receipt_seq
                .checked_add(1)
                .ok_or_else(|| StoreError::Conflict("inbox receipt_seq overflow".into()))?;
            let carrier = match (&row.status, row.carrier_bytes.as_deref()) {
                (InboxStatus::Queued, Some(bytes)) => {
                    content_ops.push(ContentOp::Put {
                        domain: domain.clone(),
                        bytes: bytes.to_vec(),
                    });
                    Some(Digest32::of_bytes(bytes))
                }
                _ => None,
            };
            deltas.push(RuntimeDelta::InboxMessage(InboxMessageEntry {
                owner: batch.owner.owner.clone(),
                session_id: batch.session_id.clone(),
                agent: batch.agent.clone(),
                message_op: row.message_op.clone(),
                ordinal: row.ordinal,
                receipt_seq: next_receipt_seq,
                input_hash: row.input_hash,
                status: row.status,
                carrier,
                dialogue_bytes: row.dialogue_bytes.clone(),
            }));
            row_writes.rows_inserted += 1;
        }
        Ok(PreparedCommit {
            value: (),
            replayed: false,
            row_writes,
            content_ops,
            deltas,
        })
    }
}
