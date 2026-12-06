//! Pure batching and budget helpers for `microcrab-fs-lister`.

pub const MAX_CHUNK_PATHS: usize = 256;
pub const DEFAULT_BATCH_SIZE: usize = 128;
pub const MAX_BATCH_SIZE: usize = 512;

/// Normalize an optional or zero limit against a sensible default.
pub fn normalized_limit(limit: u32, default: usize) -> usize {
    if limit == 0 { default } else { limit as usize }
}

/// Choose a stream read batch size aligned with the remaining entry budget.
pub fn effective_batch_size(batch_size: Option<u32>, max_entries: usize) -> u32 {
    let raw = batch_size
        .map_or(DEFAULT_BATCH_SIZE, |n| n as usize)
        .clamp(1, MAX_BATCH_SIZE);
    raw.min(max_entries.max(1)) as u32
}

/// Append `(entry_bytes, item)` pairs while staying within entry and byte budgets.
/// Returns `true` if adding another item hit the budget and truncated remaining items.
pub fn accumulate_entries<T>(
    out: &mut Vec<T>,
    used_bytes: &mut usize,
    incoming: impl IntoIterator<Item = (usize, T)>,
    max_entries: usize,
    max_bytes: usize,
) -> bool {
    for (entry_bytes, item) in incoming {
        if out.len() >= max_entries {
            return true;
        }
        if entry_bytes > max_bytes.saturating_sub(*used_bytes) {
            return true;
        }
        *used_bytes += entry_bytes;
        out.push(item);
    }
    false
}

/// Return `(base_offset, chunk)` slices of at most `MAX_CHUNK_PATHS` root paths.
pub fn chunk_windows<'a>(paths: &'a [String]) -> impl Iterator<Item = (u32, &'a [String])> {
    paths
        .chunks(MAX_CHUNK_PATHS)
        .enumerate()
        .map(|(chunk_idx, chunk)| ((chunk_idx * MAX_CHUNK_PATHS) as u32, chunk))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_size_respects_budget_and_bounds() {
        assert_eq!(effective_batch_size(None, 10_000), 128);
        assert_eq!(effective_batch_size(Some(0), 10_000), 1);
        assert_eq!(effective_batch_size(Some(2000), 10_000), 512);
        assert_eq!(effective_batch_size(Some(200), 32), 32);
    }

    #[test]
    fn accumulate_stops_at_max_entries_and_bytes() {
        let mut out = Vec::new();
        let mut used = 0usize;
        let truncated = accumulate_entries(&mut out, &mut used, [(4, "a"), (4, "b"), (4, "c")], 2, 100);
        assert!(truncated);
        assert_eq!(out, vec!["a", "b"]);
        assert_eq!(used, 8);

        let mut out2 = Vec::new();
        let mut used2 = 0usize;
        let truncated2 =
            accumulate_entries(&mut out2, &mut used2, [(6, "x"), (6, "y")], 10, 10);
        assert!(truncated2);
        assert_eq!(out2, vec!["x"]);
        assert_eq!(used2, 6);
    }

    #[test]
    fn byte_budget_applies_to_the_first_entry() {
        let mut out = Vec::new();
        let mut used = 0;
        assert!(accumulate_entries(&mut out, &mut used, [(17, "x")], 1, 16));
        assert!(out.is_empty());
        assert_eq!(used, 0);
        assert!(!accumulate_entries(&mut out, &mut used, [(17, "x")], 1, 17));
        assert_eq!(out, ["x"]);
        assert_eq!(used, 17);
    }

    #[test]
    fn chunk_windows_preserves_base_offsets() {
        let paths: Vec<String> = (0..300).map(|i| format!("d{i}")).collect();
        let windows: Vec<_> = chunk_windows(&paths).collect();
        assert_eq!(windows.len(), 2);
        assert_eq!(windows[0].0, 0);
        assert_eq!(windows[0].1.len(), 256);
        assert_eq!(windows[1].0, 256);
        assert_eq!(windows[1].1.len(), 44);
    }
}
