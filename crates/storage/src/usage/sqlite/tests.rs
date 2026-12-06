use super::*;

fn path() -> std::path::PathBuf {
    std::env::temp_dir()
        .join(format!("microcrab-usage-{}", uuid::Uuid::new_v4()))
        .join("storage.sqlite")
}

fn add_row(total: &mut usize, _: &[u8]) -> Result<(), Error> {
    *total += 1;
    Ok(())
}

#[test]
fn frames_keep_logical_ids_scope_and_the_read_snapshot() {
    let path = path();
    let scope = AuditScope::new("owner", "root", "child");
    let name = "usage.jsonl";
    let legacy = format!("{{\"text\":\"{}\"}}\n", "x".repeat(5000)).into_bytes();
    let mut store = SqliteUsageStore::open(&path, scope.clone(), name).unwrap();
    let first = store.append(&legacy).unwrap();
    store.save_checkpoint(first, b"1").unwrap();
    drop(store);

    let pinned = open_read_only_table(&path, "usage_records")
        .unwrap()
        .unwrap();
    let mut store =
        SqliteUsageStore::open_with_frame_bytes(&path, scope.clone(), name, 2048).unwrap();
    let foreign = AuditScope::new("other", "root", "child");
    let mut other =
        SqliteUsageStore::open_with_frame_bytes(&path, foreign.clone(), name, 2048).unwrap();
    let other_id = other.append(b"{}\n").unwrap();
    let row = format!("{{\"text\":\"{}\\n\"}}\n", "🦀".repeat(270_000)).into_bytes();
    let second = store.append(&row).unwrap();
    assert_eq!(second, other_id + 1);
    let summary = vec![b'2'; 4096];
    store.save_checkpoint(second, &summary).unwrap();
    let pinned_checkpoint = store.key.checkpoint(&pinned).unwrap().unwrap();
    assert_eq!(pinned_checkpoint, (first, b"1".to_vec()));
    assert_eq!(
        read_after(&store.key, &pinned, 0).unwrap(),
        (first, vec![legacy.clone()])
    );
    let max_frame = |table: &str| {
        store
            .connection
            .query_row(
                &format!("SELECT max(length(frame)) FROM {table}"),
                [],
                |row| row.get::<_, u64>(0),
            )
            .unwrap()
    };
    assert_eq!(max_frame("usage_record_fragments"), 2048);
    assert_eq!(max_frame("usage_summary_fragments"), 2048);
    drop(store);

    let mut reopened =
        SqliteUsageStore::open_with_frame_bytes(&path, scope.clone(), name, 1024).unwrap();
    assert_eq!(reopened.read().unwrap(), vec![legacy, row]);
    assert_eq!(reopened.read_after(first).unwrap().0, second);
    assert_eq!(reopened.read_checkpoint().unwrap(), Some((second, summary)));
    assert_eq!(
        SqliteUsageStore::inspect(&path, &foreign, name).unwrap(),
        vec![b"{}\n".to_vec()]
    );
    let third = reopened.append(b"{\"third\":true}\n").unwrap();
    reopened.save_checkpoint(third, b"3").unwrap();
    assert_eq!(
        reopened.read_checkpoint().unwrap(),
        Some((third, b"3".to_vec()))
    );
    let count: u64 = reopened
        .connection
        .query_row("SELECT count(*) FROM usage_summary_fragments", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(count, 0);
}

#[test]
fn a_fragment_write_failure_rolls_back_the_record_or_checkpoint_replacement() {
    let path = path();
    let scope = AuditScope::new("owner", "root", "root");
    let name = "usage.jsonl";
    let mut store = SqliteUsageStore::open_with_frame_bytes(&path, scope, name, 1024).unwrap();
    let first = store.append(b"{}\n").unwrap();
    let prior = vec![b'1'; 4096];
    store.save_checkpoint(first, &prior).unwrap();
    store.connection.execute_batch("CREATE TRIGGER reject_row BEFORE INSERT ON usage_record_fragments WHEN new.ordinal=1 BEGIN SELECT raise(ABORT,'record fragment failure'); END;
        CREATE TRIGGER reject_summary BEFORE INSERT ON usage_summary_fragments WHEN new.ordinal=1 BEGIN SELECT raise(ABORT,'summary fragment failure'); END;").unwrap();
    let large = format!("{{\"text\":\"{}\"}}\n", "x".repeat(5000));
    assert!(store.append(large.as_bytes()).is_err());
    assert!(store.save_checkpoint(first, large.as_bytes()).is_err());
    assert_eq!(
        store.read_after(0).unwrap(),
        (first, vec![b"{}\n".to_vec()])
    );
    assert_eq!(store.read_checkpoint().unwrap(), Some((first, prior)));

    store
        .connection
        .execute_batch("DROP TRIGGER reject_row;")
        .unwrap();
    let last = store.append(large.as_bytes()).unwrap();
    assert_eq!(last, first + 1);
    store
        .connection
        .execute(
            "DELETE FROM usage_record_fragments WHERE record_id=?1 AND ordinal=1",
            [last],
        )
        .unwrap();
    assert!(store.read_after(first).is_err());
}

#[test]
fn invalid_checkpoint_totals_replay_the_whole_pinned_scope() {
    let path = path();
    let scope = AuditScope::new("owner", "root", "child");
    let name = "usage.jsonl";
    let mut store =
        SqliteUsageStore::open_with_frame_bytes(&path, scope.clone(), name, 1024).unwrap();
    store.append(b"{}\n").unwrap();
    let second = store.append(b"{}\n").unwrap();
    store.save_checkpoint(second, b"malformed totals").unwrap();
    store.append(b"{}\n").unwrap();
    let decode = |bytes: &[u8]| serde_json::from_slice::<usize>(bytes).ok();
    assert_eq!(store.recover(decode, add_row).unwrap(), 3);
    assert_eq!(
        SqliteUsageStore::inspect_replay(&path, &scope, name, decode, add_row).unwrap(),
        3
    );

    store
        .connection
        .execute(
            "UPDATE usage_totals SET last_id=999999,summary=?1",
            [b"12345".as_slice()],
        )
        .unwrap();
    assert_eq!(
        SqliteUsageStore::inspect_replay(&path, &scope, name, decode, add_row).unwrap(),
        3
    );
}

#[test]
fn root_purge_cascades_usage_fragments_without_touching_a_foreign_scope() {
    let path = path();
    let owned = AuditScope::new("owner", "root", "child");
    let foreign = AuditScope::new("other", "root", "child");
    let name = "usage.jsonl";
    let large = format!("{{\"text\":\"{}\"}}\n", "x".repeat(3000)).into_bytes();
    let populate = |scope: &AuditScope| {
        let mut store =
            SqliteUsageStore::open_with_frame_bytes(&path, scope.clone(), name, 1024).unwrap();
        let id = store.append(&large).unwrap();
        store.save_checkpoint(id, &large).unwrap();
        id
    };
    let owned_id = populate(&owned);
    let foreign_id = populate(&foreign);
    crate::audit::SqliteAuditStore::purge_root(&path, "owner", "root").unwrap();
    let connection = open_read_only_table(&path, "usage_records")
        .unwrap()
        .unwrap();
    let row_ids = |id| {
        connection
            .query_row(
                "SELECT count(*) FROM usage_record_fragments WHERE record_id=?1",
                [id],
                |row| row.get::<_, u64>(0),
            )
            .unwrap()
    };
    let summary_ids = |owner: &str| {
        connection
            .query_row(
                "SELECT count(*) FROM usage_summary_fragments WHERE owner=?1",
                [owner],
                |row| row.get::<_, u64>(0),
            )
            .unwrap()
    };
    assert_eq!(row_ids(owned_id), 0);
    assert_eq!(summary_ids("owner"), 0);
    assert!(row_ids(foreign_id) > 1);
    assert!(summary_ids("other") > 1);
    assert_eq!(
        SqliteUsageStore::inspect(&path, &foreign, name).unwrap(),
        vec![large]
    );
}
