//! Stream, Display, and Usage reads and two-phase prepares for `RuntimeStateKernel`.

use super::{ContentOp, PreparedCommit, RuntimeDelta, RuntimeStateKernel, stream_key_str};
use crate::ir::types::*;

impl RuntimeStateKernel {
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_append_event(
        &self,
        key: StreamKey,
        expected_seq: u64,
        origin: String,
        input_hash: Digest32,
        body_bytes: &[u8],
        extra_blobs: Vec<Vec<u8>>,
        event_kind: String,
        prev_hash: Option<Digest32>,
        record_hash: Option<Digest32>,
        attempt: Option<String>,
        occurred_ms: u64,
        metrics_bytes: Option<Vec<u8>>,
        display_blocks: Vec<DisplayBlockEntry>,
        display_links: Vec<DisplayLinkEntry>,
        checkpoint_bytes: Option<Vec<u8>>,
    ) -> StoreResult<PreparedCommit<(StreamHeadEntry, StreamEventEntry)>> {
        key.validate()?;
        validate_id("origin", &origin)?;
        self.check_live(&key.owner, &key.session_id, true)?;
        key.validate_display(attempt.as_deref(), &display_blocks, &display_links)?;
        let sk = stream_key_str(&key);
        let origin_key = format!("{sk}\0{origin}");
        if let Some(&existing_seq) = self.stream_origins.get(&origin_key) {
            let ek = format!("{sk}\0{existing_seq:020}");
            let existing = self
                .stream_events
                .get(&ek)
                .cloned()
                .ok_or_else(|| StoreError::Corrupt("origin references missing event".into()))?;
            if existing.input_hash != input_hash || existing.event_kind != event_kind {
                return Err(StoreError::Conflict(
                    "stream origin already bound to different input/event_kind".into(),
                ));
            }
            let head =
                self.streams.get(&sk).cloned().ok_or_else(|| {
                    StoreError::Corrupt("event present without stream head".into())
                })?;
            return Ok(PreparedCommit::replayed((head, existing)));
        }
        let prior_head = self.streams.get(&sk);
        let cur_seq = prior_head.map_or(0, |h| h.seq);
        if cur_seq != expected_seq {
            return Err(StoreError::Conflict(format!(
                "stale stream seq: expected {expected_seq}, actual {cur_seq}"
            )));
        }
        let domain = ContentDomain::Session {
            owner: key.owner.clone(),
            session_id: key.session_id.clone(),
        };
        let mut content_ops = Vec::with_capacity(extra_blobs.len() + 2);
        for blob in extra_blobs {
            content_ops.push(ContentOp::Put {
                domain: domain.clone(),
                bytes: blob,
            });
        }
        let body = Digest32::of_bytes(body_bytes);
        content_ops.push(ContentOp::Put {
            domain: domain.clone(),
            bytes: body_bytes.to_vec(),
        });
        let checkpoint = match checkpoint_bytes {
            Some(bytes) => {
                let dig = Digest32::of_bytes(&bytes);
                content_ops.push(ContentOp::Put { domain, bytes });
                Some(dig)
            }
            None => prior_head.and_then(|h| h.checkpoint),
        };
        let next_seq = cur_seq + 1;
        let event = StreamEventEntry {
            key: key.clone(),
            seq: next_seq,
            origin,
            input_hash,
            body,
            event_kind,
            prev_hash,
            record_hash,
            epoch: None,
            turn_no: None,
            round_no: None,
            call_id: None,
            request_hash: None,
            attempt,
            occurred_ms,
            metrics_bytes,
        };
        let next_head = StreamHeadEntry {
            key: key.clone(),
            seq: next_seq,
            chain: record_hash.or_else(|| prior_head.and_then(|h| h.chain)),
            checkpoint_seq: if checkpoint.is_some() && key.kind == StreamKind::Display {
                Some(next_seq)
            } else {
                prior_head.and_then(|h| h.checkpoint_seq)
            },
            checkpoint,
            dashboard_through: prior_head.and_then(|h| h.dashboard_through),
        };
        let mut row_writes = WriteCounts {
            rows_inserted: 1 + u64::from(prior_head.is_none()),
            rows_updated: u64::from(prior_head.is_some()),
            ..WriteCounts::zero()
        };
        let mut deltas = vec![
            RuntimeDelta::StreamHead(next_head.clone()),
            RuntimeDelta::StreamEvent {
                key: format!("{sk}\0{next_seq:020}"),
                origin_key,
                event: event.clone(),
            },
        ];
        if key.kind == StreamKind::Display {
            for block in display_blocks {
                let bkey = format!("{}\0{}\0{}", key.owner, key.session_id, block.block_id);
                if self.display_blocks.contains_key(&bkey) {
                    row_writes.rows_updated += 1;
                } else {
                    row_writes.rows_inserted += 1;
                }
                deltas.push(RuntimeDelta::DisplayBlock(block));
            }
            for link in display_links {
                let lkey = format!(
                    "{}\0{}\0{:?}\0{}",
                    key.owner, key.session_id, link.kind, link.link_key
                );
                if link.kind == DisplayLinkKind::SelectionIntent
                    && link.intent_bytes.is_none()
                    && link.target.is_none()
                {
                    if self.display_links.contains_key(&lkey) {
                        row_writes.rows_deleted += 1;
                    }
                    deltas.push(RuntimeDelta::DisplayLink(link));
                    continue;
                }
                if self.display_links.contains_key(&lkey) {
                    row_writes.rows_updated += 1;
                } else {
                    row_writes.rows_inserted += 1;
                }
                deltas.push(RuntimeDelta::DisplayLink(link));
            }
        }
        Ok(PreparedCommit {
            value: (next_head, event),
            replayed: false,
            row_writes,
            content_ops,
            deltas,
        })
    }

    pub fn prepare_usage_checkpoint(
        &self,
        key: &StreamKey,
        expected_checkpoint_seq: u64,
        new_checkpoint_seq: u64,
        summary_bytes: &[u8],
    ) -> StoreResult<PreparedCommit<StreamHeadEntry>> {
        key.validate()?;
        if key.kind != StreamKind::Usage {
            return Err(StoreError::InvalidInput(
                "usage checkpoint applies only to usage streams".into(),
            ));
        }
        self.check_live(&key.owner, &key.session_id, true)?;
        let sk = stream_key_str(key);
        let mut head = self
            .streams
            .get(&sk)
            .cloned()
            .ok_or_else(|| StoreError::NotFound("usage stream not found".into()))?;
        if let Some(replay) =
            head.check_usage_checkpoint(expected_checkpoint_seq, new_checkpoint_seq, summary_bytes)?
        {
            return Ok(PreparedCommit::replayed(replay.value));
        }
        let domain = ContentDomain::Session {
            owner: key.owner.clone(),
            session_id: key.session_id.clone(),
        };
        head.checkpoint_seq = Some(new_checkpoint_seq);
        head.checkpoint = Some(Digest32::of_bytes(summary_bytes));
        Ok(PreparedCommit {
            value: head.clone(),
            replayed: false,
            row_writes: WriteCounts {
                rows_updated: 1,
                ..WriteCounts::zero()
            },
            content_ops: vec![ContentOp::Put {
                domain,
                bytes: summary_bytes.to_vec(),
            }],
            deltas: vec![RuntimeDelta::StreamHead(head)],
        })
    }

    pub fn get_stream_head(&self, key: &StreamKey) -> StoreResult<Option<StreamHeadEntry>> {
        key.validate()?;
        Ok(self.streams.get(&stream_key_str(key)).cloned())
    }

    pub fn read_events(
        &self,
        key: &StreamKey,
        after_seq: u64,
        limit: usize,
    ) -> StoreResult<Vec<StreamEventEntry>> {
        key.validate()?;
        let sk = stream_key_str(key);
        let prefix = format!("{sk}\0");
        let start = format!("{prefix}{:020}", after_seq.saturating_add(1));
        Ok(self
            .stream_events
            .range(start..)
            .take_while(|(k, _)| k.starts_with(&prefix))
            .take(limit)
            .map(|(_, e)| e.clone())
            .collect())
    }

    pub fn read_display_block(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        block_id: &str,
    ) -> StoreResult<Option<DisplayBlockEntry>> {
        Ok(self
            .display_blocks
            .get(&format!("{}\0{session_id}\0{block_id}", owner.owner))
            .cloned())
    }

    pub fn read_display_link(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        kind: DisplayLinkKind,
        link_key: &str,
    ) -> StoreResult<Option<DisplayLinkEntry>> {
        Ok(self
            .display_links
            .get(&format!(
                "{}\0{session_id}\0{kind:?}\0{link_key}",
                owner.owner
            ))
            .cloned())
    }

    pub fn list_display_blocks(
        &self,
        owner: &OwnerScope,
        session_id: &str,
    ) -> StoreResult<Vec<DisplayBlockEntry>> {
        let prefix = format!("{}\0{session_id}\0", owner.owner);
        Ok(self
            .display_blocks
            .range(prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&prefix))
            .map(|(_, v)| v.clone())
            .collect())
    }

    pub fn list_display_links(
        &self,
        owner: &OwnerScope,
        session_id: &str,
    ) -> StoreResult<Vec<DisplayLinkEntry>> {
        let prefix = format!("{}\0{session_id}\0", owner.owner);
        Ok(self
            .display_links
            .range(prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&prefix))
            .map(|(_, v)| v.clone())
            .collect())
    }
}
