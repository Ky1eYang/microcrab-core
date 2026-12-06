//! Auxiliary WASM component consuming `microcrab:host/fs-async@0.2.0` streams
//! and enforcing guest-requested entry/byte budgets with early stream cancellation.

mod logic;

wit_bindgen::generate!({
    path: "wit",
    world: "fs-lister",
    generate_all,
});

use crate::exports::microcrab::fs_lister::lister::{
    Guest, ListBatchResult, ListRequest, ListedEntry,
};
use crate::microcrab::host::{
    fs_async::{self, ListEntry, ListStreamOptions},
    types::HostError,
};
use logic::{accumulate_entries, chunk_windows, effective_batch_size, normalized_limit};
use wit_bindgen::StreamResult;

const DEFAULT_MAX_ENTRIES: usize = 32_768;
const DEFAULT_MAX_BYTES: usize = 4 * 1024 * 1024;
const STREAM_READ_CAP: usize = 512;

struct FsLister;

export!(FsLister);

impl Guest for FsLister {
    async fn list_batch(req: ListRequest) -> Result<ListBatchResult, HostError> {
        if req.paths.is_empty() {
            return Ok(ListBatchResult {
                entries: Vec::new(),
                truncated: false,
            });
        }

        let max_entries = normalized_limit(req.max_entries, DEFAULT_MAX_ENTRIES);
        let max_bytes = normalized_limit(req.max_bytes, DEFAULT_MAX_BYTES);
        let batch_size = effective_batch_size(req.batch_size, max_entries);

        let mut collected = Vec::new();
        let mut used_bytes = 0usize;
        let mut truncated = false;

        for (base_offset, chunk) in chunk_windows(&req.paths) {
            let remaining_entries = max_entries.saturating_sub(collected.len());
            if remaining_entries == 0 {
                truncated = true;
                break;
            }

            let opts = ListStreamOptions {
                recursive: req.recursive,
                include_hidden: req.include_hidden,
                depth: req.depth,
                batch_size: Some(effective_batch_size(Some(batch_size), remaining_entries)),
            };

            let stream_pair = fs_async::list(chunk.to_vec(), opts).await?;
            let mut entries_stream = stream_pair.entries;
            let terminal = stream_pair.terminal;

            let read_cap = (batch_size as usize).clamp(1, STREAM_READ_CAP);
            let mut buf = Vec::<ListEntry>::with_capacity(read_cap);
            let mut hit_budget = false;
            let mut stream_completed = false;

            loop {
                let (status, returned) = entries_stream.read(buf).await;
                buf = returned;
                let drained = std::mem::take(&mut buf);
                if !drained.is_empty() {
                    let hit = accumulate_entries(
                        &mut collected,
                        &mut used_bytes,
                        drained.into_iter().map(|entry| {
                            let entry_bytes = entry.name.len().saturating_add(16);
                            let mapped = ListedEntry {
                                root_index: base_offset.saturating_add(entry.root_index),
                                name: entry.name,
                                kind: entry.kind,
                            };
                            (entry_bytes, mapped)
                        }),
                        max_entries,
                        max_bytes,
                    );
                    if hit {
                        hit_budget = true;
                        break;
                    }
                }
                buf = Vec::with_capacity(read_cap);

                match status {
                    StreamResult::Complete(_) => continue,
                    StreamResult::Dropped | StreamResult::Cancelled => {
                        stream_completed = true;
                        break;
                    }
                }
            }

            if hit_budget {
                // Dropping the stream reader and terminal future before completion
                // cancels the host's stream producer and remote Local Bridge cursor.
                drop(entries_stream);
                drop(terminal);
                truncated = true;
                break;
            }

            drop(entries_stream);
            if stream_completed {
                terminal.await?;
            }
        }

        Ok(ListBatchResult {
            entries: collected,
            truncated,
        })
    }
}
