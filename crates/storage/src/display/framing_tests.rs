use super::*;
use crate::record_frames;
#[cfg(feature = "storage-file")]
use crate::record_frames::MAGIC;

const LARGER: usize = 2048;
const SMALLER: usize = 1024;

fn next(graph: &mut DisplayGraph, attempt: &str, body: &str) -> ArchiveRecord {
    let sequence = graph.high_water + 1;
    let mut row = record(sequence, attempt, body);
    graph.decorate(&mut row, sequence * 10).unwrap();
    graph.apply(&row).unwrap();
    row
}

fn envelope(previous: Option<String>, row: &ArchiveRecord) -> Envelope {
    Envelope {
        hash: hash(previous.as_deref(), row).unwrap(),
        previous,
        record: row.clone(),
    }
}

fn assert_graph(source: &DisplaySource, expected: &DisplayGraph) {
    let restored = source.graph().unwrap().unwrap();
    assert_eq!(restored.high_water, expected.high_water);
    assert_eq!(restored.selected_head, expected.selected_head);
    assert_eq!(restored.blocks, expected.blocks);
    assert_eq!(restored.attempt_parents, expected.attempt_parents);
    for id in restored.blocks.keys() {
        assert_eq!(restored.content_bytes(id), expected.content_bytes(id));
    }
}

#[cfg(feature = "storage-file")]
fn frame_sizes(mut bytes: &[u8], cap: usize) -> usize {
    let mut count = 0;
    while !bytes.is_empty() {
        assert_eq!(&bytes[..MAGIC.len()], MAGIC);
        let payload = u64::from_be_bytes(bytes[16..24].try_into().unwrap()) as usize;
        let frame_size = 57 + payload;
        assert!(frame_size <= cap);
        bytes = &bytes[frame_size..];
        count += 1;
    }
    count
}

#[cfg(feature = "storage-file")]
#[test]
fn file_preserves_mixed_graph_lanes_and_exact_archive_bytes_at_lower_cap() {
    let directory = Directory::new();
    let path = directory.0.join("display");
    let scope = DisplayScope::new("a", "root", "session");
    let source = DisplaySource::File {
        directory: path.clone(),
        scope: scope.clone(),
    };
    let mut graph = DisplayGraph::empty(scope.clone());
    let first = next(&mut graph, "legacy", "small");
    let body = "原文🦀\\\"".repeat(800);
    let attempt = "large-attempt-".repeat(220);
    let second = next(&mut graph, &attempt, &body);
    let first_envelope = envelope(None, &first);
    let second_envelope = envelope(Some(first_envelope.hash.clone()), &second);
    let head_bytes = serde_json::to_vec(&Head {
        sequence: 2,
        hash: Some(second_envelope.hash.clone()),
        ..Head::empty(scope)
    })
    .unwrap();
    let mut writer = source.open_with_frame_bytes(LARGER).unwrap();
    writer.append(0, &first).unwrap();
    writer.append(1, &second).unwrap();
    drop(writer);

    let lane = path.join("graph_delta.jsonl");
    let first_path = path.join("00000000000000000001.json");
    let second_path = path.join("00000000000000000002.json");
    let head_path = path.join("head.json");
    let second_bytes = fs::read(&second_path).unwrap();
    assert_eq!(
        fs::read(first_path).unwrap(),
        serde_json::to_vec(&first_envelope).unwrap()
    );
    assert!(frame_sizes(&second_bytes, LARGER) > 1);
    assert_eq!(
        record_frames::read(second_bytes.as_slice(), usize::MAX).unwrap(),
        serde_json::to_vec(&second_envelope).unwrap()
    );
    let mut graph_bytes = fs::read(&lane).unwrap();
    let newline = graph_bytes.iter().position(|byte| *byte == b'\n').unwrap();
    assert!(frame_sizes(&graph_bytes[newline + 1..], LARGER) > 1);

    // Preserve the exact damaged suffix if the next writer encounters it.
    graph_bytes.extend_from_slice(&MAGIC[..MAGIC.len() - 1]);
    fs::write(&lane, &graph_bytes).unwrap();
    let mut writer = source.open_with_frame_bytes(SMALLER).unwrap();
    assert_eq!(writer.revision().unwrap(), 2);
    assert_eq!(
        source.query(0, None, 2).unwrap().unwrap().records,
        vec![first, second]
    );
    assert_eq!(fs::read(&head_path).unwrap(), head_bytes);
    assert_graph(&source, &graph);

    let third = next(&mut graph, &attempt, &body);
    writer.append(2, &third).unwrap();
    drop(writer);
    assert_eq!(fs::read(&lane).unwrap(), graph_bytes);
    assert_eq!(fs::read(&second_path).unwrap(), second_bytes);
    assert!(
        frame_sizes(
            &fs::read(path.join("00000000000000000003.json")).unwrap(),
            SMALLER
        ) > 1
    );
    assert_graph(&source, &graph);
    let reopened = source.open_with_frame_bytes(SMALLER).unwrap();
    drop(reopened);

    fs::write(&second_path, &second_bytes[..second_bytes.len() - 1]).unwrap();
    assert!(source.query(0, Some(1), 1).is_ok());
    assert!(source.query(1, None, 1).is_err());
    assert!(source.open_with_frame_bytes(SMALLER).is_err());
    assert_eq!(source.revision().unwrap(), Some(3));
}

#[cfg(feature = "storage-sqlite")]
#[test]
fn sqlite_framed_graph_reopens_at_lower_cap_and_failed_commit_rolls_back() {
    let directory = Directory::new();
    let path = directory.0.join("display.db");
    let scope = DisplayScope::new("owner", &"root".repeat(900), "session");
    let source = DisplaySource::Sqlite {
        database: path.clone(),
        scope: scope.clone(),
    };
    let mut graph = DisplayGraph::empty(scope);
    let attempt = "large-attempt-".repeat(220);
    let body = "原文🦀\\\"".repeat(800);
    let first = next(&mut graph, &attempt, &body);
    let first_envelope = envelope(None, &first);
    let mut writer = source.open_with_frame_bytes(LARGER).unwrap();
    writer.append(0, &first).unwrap();
    drop(writer);

    let connection = rusqlite::Connection::open(path).unwrap();
    let max_frame = |kind: &str| -> u64 {
        connection
            .query_row(
                "SELECT max(length(body)) FROM display_record_fragments WHERE kind=?1",
                [kind],
                |row| row.get(0),
            )
            .unwrap()
    };
    for kind in ["record", "meta", "block"] {
        assert_eq!(max_frame(kind), LARGER as u64);
    }
    let head = || -> (u64, String) {
        connection
            .query_row("SELECT sequence,hash FROM display_streams", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .unwrap()
    };
    let fragments = || -> u64 {
        connection
            .query_row("SELECT count(*) FROM display_record_fragments", [], |row| {
                row.get(0)
            })
            .unwrap()
    };
    let mut statement = connection.prepare("SELECT ordinal,body FROM display_record_fragments WHERE kind='record' AND record_key='1' ORDER BY ordinal").unwrap();
    let bytes = record_frames::read(
        record_frames::FragmentRows::new(statement.query([]).unwrap()),
        usize::MAX,
    )
    .unwrap();
    assert_eq!(bytes, serde_json::to_vec(&first_envelope).unwrap());
    assert_eq!(head(), (1, first_envelope.hash.clone()));

    let mut writer = source.open_with_frame_bytes(SMALLER).unwrap();
    assert_eq!(writer.revision().unwrap(), 1);
    assert_eq!(
        source.query(0, None, 1).unwrap().unwrap().records,
        vec![first]
    );
    assert_graph(&source, &graph);
    let second = next(&mut graph, &attempt, &body);
    let original_count = fragments();
    connection.execute_batch("CREATE TRIGGER reject_display_graph BEFORE UPDATE ON display_graph_meta BEGIN SELECT RAISE(ABORT, 'fixture rejects graph update'); END;").unwrap();
    assert!(writer.append(1, &second).is_err());
    assert_eq!(head(), (1, first_envelope.hash));
    assert_eq!(fragments(), original_count);
    assert_eq!(writer.revision().unwrap(), 1);
    connection
        .execute_batch("DROP TRIGGER reject_display_graph")
        .unwrap();
    writer.append(1, &second).unwrap();
    drop(writer);
    assert_eq!(max_frame("meta"), SMALLER as u64);
    assert_graph(&source, &graph);

    assert_eq!(connection.execute("DELETE FROM display_record_fragments WHERE kind='record' AND record_key='2' AND ordinal=1", []).unwrap(), 1);
    assert!(source.query(0, Some(1), 1).is_ok());
    assert!(source.query(1, None, 1).is_err());
    assert!(source.open_with_frame_bytes(SMALLER).is_err());
    assert_eq!(source.revision().unwrap(), Some(2));
}
