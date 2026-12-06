use super::*;
fn root() -> PathBuf {
    std::env::temp_dir().join(format!("microcrab-audit-{}", uuid::Uuid::new_v4()))
}
fn record(
    store: &mut SqliteAuditStore,
    seq: u64,
    previous: Option<&str>,
    hash: &str,
) -> Result<(), Error> {
    let bytes = serde_json::to_vec(&serde_json::json!({"sequence":seq,"previous":previous,"sha256":hash,"data":{"kind":"format","format":"test"}})).unwrap();
    let mut line = bytes;
    line.push(b'\n');
    store.append(seq - 1, previous, seq, hash, &line)
}
#[test]
fn expected_head_conflict_does_not_commit_record_or_notify_new_head() {
    let directory = root();
    let path = directory.join("storage.sqlite");
    let scope = AuditScope::new("owner", "root", "root");
    let mut store = SqliteAuditStore::open(&path, scope.clone()).unwrap();
    record(&mut store, 1, None, "first").unwrap();
    assert!(record(&mut store, 2, Some("stale"), "second").is_err());
    let mut reader = SqliteAuditStore::inspect(&path, &scope).unwrap().unwrap();
    let mut bytes = String::new();
    reader.read_to_string(&mut bytes).unwrap();
    assert_eq!(bytes.lines().count(), 1);
    record(&mut store, 2, Some("first"), "second").unwrap();
    assert!(SqliteAuditStore::open(&path, scope.clone()).is_err());
    drop(store);
    let mut reopened = SqliteAuditStore::open(&path, scope).unwrap();
    record(&mut reopened, 3, Some("second"), "third").unwrap();
}
#[test]
fn framed_append_keeps_scope_indexes_and_head_atomic() {
    let path = root().join("storage.sqlite");
    let scope = AuditScope::new("owner", "root", "child");
    let other = AuditScope::new("other", "other-root", "other-child");
    let mut legacy = SqliteAuditStore::open(&path, scope.clone()).unwrap();
    let mut prior = format!(
        "{{\"data\":{{\"kind\":\"format\",\"padding\":\"{}\"}}}}",
        "x".repeat(4096)
    )
    .into_bytes();
    prior.push(b'\n');
    legacy.append(0, None, 1, "first", &prior).unwrap();
    drop(legacy);
    let mut pinned = SqliteAuditStore::inspect(&path, &scope).unwrap().unwrap();
    let mut writer = SqliteAuditStore::open_with_frame_bytes(&path, scope.clone(), 2048).unwrap();
    let mut foreign = SqliteAuditStore::open_with_frame_bytes(&path, other.clone(), 2048).unwrap();
    record(&mut foreign, 1, None, "first").unwrap();
    let mut bytes = serde_json::to_vec(&serde_json::json!({"data": {
        "kind":"published", "request_hash":"request-head", "record":{"body":{
            "epoch":2, "turn_id":5, "round":3, "call_id":"call", "response":"🦀".repeat(1500)
        }}
    }}))
    .unwrap();
    bytes.push(b'\n');
    foreign
        .append(1, Some("first"), 2, "second", &bytes)
        .unwrap();

    let connection = Connection::open(&path).unwrap();
    connection.execute_batch("CREATE TRIGGER fail_audit_fragment BEFORE INSERT ON audit_record_fragments
         WHEN NEW.owner='owner' AND NEW.ordinal=1 BEGIN SELECT RAISE(ABORT,'fixture fragment failure'); END;")
        .unwrap();
    assert!(
        writer
            .append(1, Some("first"), 2, "second", &bytes)
            .is_err()
    );
    assert_eq!(SqliteAuditStore::revision(&path, &scope).unwrap(), Some(1));
    for table in ["audit_records", "audit_record_fragments"] {
        let present: bool = connection
            .query_row(
                &format!("SELECT EXISTS(SELECT 1 FROM {table} WHERE owner='owner' AND sequence=2)"),
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!present);
    }
    connection
        .execute_batch("DROP TRIGGER fail_audit_fragment;")
        .unwrap();
    writer
        .append(1, Some("first"), 2, "second", &bytes)
        .unwrap();
    let index: (String, i64, i64, i64, String, String) = connection
        .query_row(
            "SELECT kind,epoch,turn,round,call_id,request_hash FROM audit_records
         WHERE owner='owner' AND root_session='root' AND session='child' AND sequence=2",
            [],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(
        index,
        (
            "published".into(),
            2,
            5,
            3,
            "call".into(),
            "request-head".into()
        )
    );
    let (count, max): (u64, u64) = connection
        .query_row(
            "SELECT count(*), max(length(frame)) FROM audit_record_fragments
         WHERE owner='owner' AND root_session='root' AND session='child' AND sequence=2",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert!(count > 1);
    assert_eq!(max, 2048);
    let mut read = Vec::new();
    pinned.read_to_end(&mut read).unwrap();
    assert_eq!(read, prior);
    drop(writer);
    let mut reopened = SqliteAuditStore::open_with_frame_bytes(&path, scope.clone(), 1024).unwrap();
    read.clear();
    reopened.reader().unwrap().read_to_end(&mut read).unwrap();
    assert_eq!(read, [prior, bytes].concat());
    assert!(
        SqliteAuditStore::inspect(&path, &AuditScope::new("other", "root", "child"))
            .unwrap()
            .is_none()
    );

    connection
        .execute(
            "DELETE FROM audit_record_fragments WHERE owner='owner' AND root_session='root'
         AND session='child' AND sequence=2 AND ordinal=1",
            [],
        )
        .unwrap();
    let error = reopened
        .reader()
        .unwrap()
        .read_to_end(&mut Vec::new())
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(
        SqliteAuditStore::inspect(&path, &other)
            .unwrap()
            .unwrap()
            .read_to_end(&mut Vec::new())
            .is_ok()
    );
    drop(reopened);
    SqliteAuditStore::purge_root(&path, &scope.owner, &scope.root_session).unwrap();
    let remaining: u64 = connection
        .query_row(
            "SELECT count(*) FROM audit_record_fragments WHERE owner='owner'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(remaining, 0);
}

#[test]
fn root_purge_fences_live_writers_and_removes_only_authorized_descendants() {
    let directory = root();
    let path = directory.join("storage.sqlite");
    for scope in [
        AuditScope::new("owner", "root", "root"),
        AuditScope::new("owner", "root", "child"),
        AuditScope::new("owner", "other-root", "other-child"),
        AuditScope::new("other-owner", "private", "private-child"),
    ] {
        let mut store = SqliteAuditStore::open(&path, scope).unwrap();
        record(&mut store, 1, None, "first").unwrap();
    }
    let connection = Connection::open(&path).unwrap();
    connection.execute_batch("CREATE TABLE journal_nodes(session_id TEXT,id TEXT,body BLOB); CREATE TABLE journal_heads(session_id TEXT,cursor BLOB,redo BLOB);
        INSERT INTO journal_heads VALUES('root',NULL,X'00'),('child',NULL,X'00'),('other-child',NULL,X'00'),('private-child',NULL,X'00');
        INSERT INTO journal_nodes VALUES('root','node',X'00'),('child','node',X'00'),('other-child','node',X'00'),('private-child','node',X'00');
        CREATE TABLE journal_file_versions(session_id TEXT PRIMARY KEY,body BLOB NOT NULL);
        INSERT INTO journal_file_versions VALUES('root',X'00'),('child',X'00'),('other-child',X'00'),('private-child',X'00');").unwrap();
    let mut ledger = crate::usage::SqliteUsageStore::open(
        &path,
        AuditScope::new("owner", "root", "root"),
        "usage.jsonl",
    )
    .unwrap();
    ledger.append(b"{}\n").unwrap();
    for scope in [
        crate::display::DisplayScope::new("owner", "root", "root"),
        crate::display::DisplayScope::new("owner", "root", "child"),
        crate::display::DisplayScope::new("owner", "other-root", "other-child"),
        crate::display::DisplayScope::new("other-owner", "root", "foreign-child"),
    ] {
        let source = crate::display::DisplaySource::Sqlite {
            database: path.clone(),
            scope,
        };
        let mut display = source.open().unwrap();
        display
            .append(
                0,
                &crate::display::ArchiveRecord {
                    sequence: 1,
                    attempt_id: "attempt".into(),
                    event: serde_json::json!({"text":"complete thought"}),
                },
            )
            .unwrap();
    }
    let active = SqliteAuditStore::open(&path, AuditScope::new("owner", "root", "child")).unwrap();
    assert!(SqliteAuditStore::purge_root(&path, "owner", "root").is_err());
    drop(active);
    SqliteAuditStore::purge_root(&path, "owner", "root").unwrap();
    SqliteAuditStore::purge_root(&path, "owner", "root").unwrap();
    let count: u64 = connection
        .query_row("SELECT count(*) FROM journal_nodes", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 2);
    let versions = connection
        .prepare("SELECT session_id FROM journal_file_versions ORDER BY session_id")
        .unwrap()
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(versions, ["other-child", "private-child"]);
    let count: u64 = connection
        .query_row("SELECT count(*) FROM audit_streams", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 2);
    for table in ["display_streams", "display_records"] {
        let count: u64 = connection
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, 2);
        let unauthorized: u64 = connection
            .query_row(
                &format!(
                    "SELECT count(*) FROM {table} WHERE owner='other-owner' AND root_session='root'"
                ),
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(unauthorized, 1);
        let deleted: u64 = connection
            .query_row(
                &format!(
                    "SELECT count(*) FROM {table} WHERE owner='owner' AND root_session='root'"
                ),
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(deleted, 0);
    }
    assert!(
        SqliteAuditStore::inspect(&path, &AuditScope::new("owner", "root", "child"))
            .unwrap()
            .is_none()
    );
    assert!(
        crate::usage::SqliteUsageStore::inspect(
            &path,
            &AuditScope::new("owner", "root", "root"),
            "usage.jsonl"
        )
        .unwrap()
        .is_empty()
    );
}
#[test]
fn root_purge_fences_independent_display_writer_until_it_closes() {
    use crate::display::{ArchiveRecord, DisplayScope, DisplaySource};
    let path = root().join("storage.sqlite");
    let audit_scope = AuditScope::new("owner", "root", "root");
    let mut audit = SqliteAuditStore::open(&path, audit_scope.clone()).unwrap();
    record(&mut audit, 1, None, "first").unwrap();
    drop(audit);
    let source = DisplaySource::Sqlite {
        database: path.clone(),
        scope: DisplayScope::new("owner", "root", "child"),
    };
    let mut display = source.open().unwrap();
    let archived = ArchiveRecord {
        sequence: 1,
        attempt_id: "attempt".into(),
        event: serde_json::json!({"text":"retained display body"}),
    };
    display.append(0, &archived).unwrap();
    let error = SqliteAuditStore::purge_root(&path, "owner", "root").unwrap_err();
    assert!(
        error
            .to_string()
            .contains("display scope still has a live writer")
    );
    assert_eq!(
        SqliteAuditStore::revision(&path, &audit_scope).unwrap(),
        Some(1)
    );
    assert_eq!(display.revision().unwrap(), 1);
    assert_eq!(
        source.query(0, None, 10).unwrap().unwrap().records,
        vec![archived]
    );
    drop(display);

    // A live display writer in another owner's identical root remains unrelated.
    let foreign = DisplaySource::Sqlite {
        database: path.clone(),
        scope: DisplayScope::new("other-owner", "root", "foreign-child"),
    };
    let mut foreign_writer = foreign.open().unwrap();
    SqliteAuditStore::purge_root(&path, "owner", "root").unwrap();
    assert_eq!(
        SqliteAuditStore::revision(&path, &audit_scope).unwrap(),
        None
    );
    assert!(source.query(0, None, 10).unwrap().is_none());
    assert_eq!(foreign_writer.revision().unwrap(), 0);
    let mut fresh = source.open().unwrap();
    assert_eq!(fresh.revision().unwrap(), 0);
    fresh
        .append(
            0,
            &ArchiveRecord {
                sequence: 1,
                attempt_id: "fresh-attempt".into(),
                event: serde_json::json!({"text":"fresh stream"}),
            },
        )
        .unwrap();
    assert_eq!(fresh.revision().unwrap(), 1);
}

#[test]
fn root_purge_does_not_create_display_schema() {
    let directory = root();
    let path = directory.join("storage.sqlite");
    let mut audit =
        SqliteAuditStore::open(&path, AuditScope::new("owner", "root", "root")).unwrap();
    record(&mut audit, 1, None, "first").unwrap();
    drop(audit);
    SqliteAuditStore::purge_root(&path, "owner", "root").unwrap();
    let connection = Connection::open(&path).unwrap();
    let count: u64 = connection.query_row("SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('display_streams','display_records')",[],|row|row.get(0)).unwrap();
    assert_eq!(count, 0);
}

#[test]
fn missing_inspection_never_creates_a_database_or_parent_directory() {
    let directory = root();
    assert!(
        SqliteAuditStore::inspect(
            &directory.join("storage.sqlite"),
            &AuditScope::new("owner", "root", "root")
        )
        .unwrap()
        .is_none()
    );
    assert!(!directory.exists());
}
