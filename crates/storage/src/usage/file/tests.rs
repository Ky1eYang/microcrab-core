use super::*;
use std::fs;

fn directory() -> PathBuf {
    let path = std::env::temp_dir().join(format!("microcrab-usage-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&path).unwrap();
    path
}

fn collect(rows: &mut Vec<Vec<u8>>, bytes: &[u8]) -> Result<(), Error> {
    rows.push(bytes.to_vec());
    Ok(())
}

fn assert_frames(mut encoded: &[u8], cap: usize) {
    let mut count = 0;
    while !encoded.is_empty() {
        assert!(encoded.starts_with(MAGIC));
        let payload = u64::from_be_bytes(encoded[16..24].try_into().unwrap()) as usize;
        let frame = 57 + payload;
        assert!(frame <= cap);
        encoded = &encoded[frame..];
        count += 1;
    }
    assert!(count > 1);
}

#[test]
fn mixed_rows_and_summary_round_trip_exact_bytes_across_frame_sizes() {
    let directory = directory();
    let name = "usage.jsonl";
    let path = directory.join(name);
    let legacy = format!("{{\"text\":\"{}\"}}\n", "x".repeat(5000)).into_bytes();
    fs::write(&path, &legacy).unwrap();
    let mut store = FileUsageStore::open_with_frame_bytes(&directory, name, 2048).unwrap();
    let row = format!("{{\"text\":\"{}\\n\"}}\n", "🦀".repeat(270_000)).into_bytes();
    let end = store.append(&row).unwrap();
    let payload = vec![127; 4096];
    store
        .write_summary(&UsageCheckpoint {
            offset: end,
            payload: payload.clone(),
        })
        .unwrap();
    let physical = fs::read(&path).unwrap();
    assert!(physical.starts_with(&legacy));
    assert_frames(&physical[legacy.len()..], 2048);
    assert_frames(&fs::read(summary_path(&directory, name)).unwrap(), 2048);
    assert_eq!(
        FileUsageStore::read_summary(&directory, name)
            .unwrap()
            .unwrap()
            .payload,
        payload
    );
    drop(store);

    let mut reopened = FileUsageStore::open_with_frame_bytes(&directory, name, 1024).unwrap();
    let all = reopened.recover(|_| None, collect).unwrap();
    assert_eq!(all, vec![legacy.clone(), row.clone()]);
    let pinned = open_pinned(&directory, name).unwrap().unwrap();
    let late = b"{\"late\":true}\n";
    reopened.append(late).unwrap();
    assert_eq!(
        pinned.replay(None, |_| None, collect).unwrap(),
        (all, end, end)
    );
    assert_eq!(
        FileUsageStore::inspect(&directory, name, |_| None, collect).unwrap(),
        vec![legacy, row, late.to_vec()]
    );
}

#[test]
fn incomplete_tails_never_advance_the_cursor_or_allow_append() {
    let directory = directory();
    let name = "usage.jsonl";
    let path = directory.join(name);
    let row = format!("{{\"text\":\"{}\"}}\n", "x".repeat(4000));
    let mut framed = Vec::new();
    record_frames::write(&mut framed, row.as_bytes(), 1024).unwrap();
    let prior = b"{}\n";
    for suffix in [
        b"{\"half\":".as_slice(),
        &framed[..4],
        &framed[..1024],
        &framed[..framed.len() - 1],
    ] {
        let bytes = [prior.as_slice(), suffix].concat();
        fs::write(&path, &bytes).unwrap();
        let (lines, offset) = FileUsageStore::read_lines_from(&directory, name, 0).unwrap();
        assert_eq!(lines, vec!["{}"]);
        assert_eq!(offset, prior.len() as u64);
        let mut writer = FileUsageStore::open_with_frame_bytes(&directory, name, 1024).unwrap();
        assert!(writer.append(prior).is_err());
        assert_eq!(fs::read(&path).unwrap(), bytes);
    }
    fs::write(&path, [prior.as_slice(), &framed[..1024], b"MCx"].concat()).unwrap();
    assert!(FileUsageStore::read_lines(&directory, name).is_err());
    framed[57] ^= 1;
    fs::write(&path, [prior.as_slice(), &framed].concat()).unwrap();
    assert!(FileUsageStore::read_lines(&directory, name).is_err());
    fs::write(&path, [prior.as_slice(), b"MCbroken"].concat()).unwrap();
    assert!(FileUsageStore::read_lines(&directory, name).is_err());
}
