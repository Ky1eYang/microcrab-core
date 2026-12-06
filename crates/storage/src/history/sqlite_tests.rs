use super::*;
use microcrab_session::{Limits, SessionState, context::Context};
use serde_json::json;

#[tokio::test]
#[ignore = "requires an isolated SQLite and WAL copy and its Session identity"]
async fn protected_copy_cold_head() {
    use sha2::{Digest, Sha256};
    use std::path::Path;

    fn hash(path: &Path) -> std::io::Result<[u8; 32]> {
        let mut digest = Sha256::new();
        std::io::copy(&mut std::fs::File::open(path)?, &mut digest)?;
        Ok(digest.finalize().into())
    }

    let database = std::env::var_os("MICROCRAB_CASE_DATABASE")
        .map(std::path::PathBuf::from)
        .expect("set the isolated copy path");
    let target = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("storage belongs to the project workspace")
        .join("target")
        .canonicalize()
        .expect("resolve the project output directory");
    let database = database.canonicalize().expect("resolve the isolated copy");
    let relative = database.strip_prefix(&target).expect("copy must be under target");
    let case = relative.components().next().and_then(|part| part.as_os_str().to_str());
    assert!(case.is_some_and(|name| name.starts_with("v0420-saved-session-")));
    assert!(database.file_name().is_some_and(|name| name == "storage.sqlite"));
    let wal = database.with_extension("sqlite-wal");
    assert!(wal.is_file());
    assert!(wal.canonicalize().is_ok_and(|path| path == wal));
    let shm = database.with_extension("sqlite-shm");
    if std::fs::symlink_metadata(&shm).is_ok() {
        assert!(shm.canonicalize().is_ok_and(|path| path == shm));
    }

    let session = std::env::var("MICROCRAB_CASE_SESSION").expect("set the selected Session");
    let fingerprints = || (hash(&database).ok(), hash(&wal).ok());
    let before = fingerprints();
    assert!(before.0.is_some() && before.1.is_some());
    let first = SqliteJournal::inspect_head(&database, session.clone()).await;
    let second = SqliteJournal::inspect_head(&database, session.clone()).await;
    assert!(fingerprints() == before, "SQLite or WAL bytes changed");
    let first = first.ok().flatten().expect("first verified head unavailable");
    let second = second.ok().flatten().expect("second verified head unavailable");
    assert!(first.cursor.session_id == session);
    assert!(first.checkpoint.session_id == session);
    assert!(first.cursor == second.cursor && first.parent == second.parent);
    assert!(canonical_bytes(&first.checkpoint).ok().zip(canonical_bytes(&second.checkpoint).ok())
        .is_some_and(|(first, second)| first == second));

    match (std::env::var("MICROCRAB_CASE_CHECKPOINT"), std::env::var("MICROCRAB_CASE_EPOCH")) {
        (Ok(checkpoint), Ok(epoch)) => {
            assert!(first.cursor.checkpoint_id == checkpoint, "independent checkpoint differs");
            assert!(epoch.parse().ok() == Some(first.cursor.epoch), "independent epoch differs");
        }
        (Err(std::env::VarError::NotPresent), Err(std::env::VarError::NotPresent)) => {}
        _ => panic!("supply both independent cursor fields together"),
    }
}

#[tokio::test]
async fn sqlite_checkpoint_frames_reopen_at_a_lower_cap_and_detect_missing_rows() {
    let directory = root();
    let path = directory.join("store.sqlite");
    let legacy_path = directory.join("legacy.sqlite");
    let mut body = checkpoint(0, "first");
    body.session_id = format!("session{}", "\u{1}".repeat(800));
    body.recover.context.system = "Large checkpoint 🦀\n".repeat(2048);
    let session = body.session_id.clone();
    let expected = canonical_bytes(&body).unwrap();
    let legacy = SqliteJournal::open(&legacy_path, session.clone()).await.unwrap();
    let options = JournalOptions { max_frame_bytes: 4096 };
    let journal = SqliteJournal::open_with_options(&path, session.clone(), options).await.unwrap();
    let cursor = legacy.commit(None, body.clone()).await.unwrap();
    assert_eq!(journal.commit(None, body).await.unwrap(), cursor);
    legacy.close().await.unwrap();
    journal.close().await.unwrap();
    for path in [&path, &legacy_path] {
        let history = SqliteJournal::open_with_options(path, session.clone(), JournalOptions { max_frame_bytes: 1024 }).await.unwrap();
        let restored = history.restore(RestoreTarget::Head).await.unwrap();
        assert_eq!(restored.cursor, cursor);
        assert_eq!(canonical_bytes(&restored.checkpoint).unwrap(), expected);
        history.close().await.unwrap();
    }

    let connection = rusqlite::Connection::open(&path).unwrap();
    for kind in ["node", "cursor", "payload"] {
        let (count, largest): (i64, usize) = connection.query_row(
            "SELECT count(*), max(length(body)) FROM journal_record_fragments WHERE session_id=?1 AND kind=?2",
            rusqlite::params![session, kind],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ).unwrap();
        assert!(count > 1, "{kind}");
        assert!(largest <= options.max_frame_bytes, "{kind}");
    }
    let changed = connection.execute(
        "DELETE FROM journal_record_fragments WHERE session_id=?1 AND kind='payload' AND ordinal=1",
        [&session],
    ).unwrap();
    assert_eq!(changed, 1);
    drop(connection);
    assert!(SqliteJournal::open(&path, session.clone()).await.is_err());
    assert_eq!(SqliteJournal::inspect_cursor(&path, session).await.unwrap(), Some(cursor));
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn sqlite_request_heads_retain_compaction_epochs_and_exclude_siblings() {
    let directory = root();
    let path = directory.join("store.sqlite");
    let journal = SqliteJournal::open(&path, "session-1".into())
        .await
        .unwrap();
    let mut first = checkpoint(0, "a");
    first.request_head = Some("a".repeat(64));
    let a = journal.commit(None, first).await.unwrap();
    let mut second = checkpoint(1, "b");
    second.request_head = Some("b".repeat(64));
    let b = journal.commit(Some(a.clone()), second).await.unwrap();
    journal
        .move_head(b.clone(), a.clone(), Travel::Undo)
        .await
        .unwrap();
    let c = journal
        .commit(Some(a.clone()), checkpoint(2, "c"))
        .await
        .unwrap();
    assert_eq!(
        SqliteJournal::inspect_request_heads(&path, "session-1".into(), c.checkpoint_id.clone())
            .await
            .unwrap(),
        vec![
            (c.checkpoint_id.clone(), None),
            (a.checkpoint_id.clone(), Some("a".repeat(64)))
        ]
    );
    assert_eq!(
        SqliteJournal::inspect_request_heads(&path, "session-1".into(), b.checkpoint_id.clone())
            .await
            .unwrap(),
        vec![
            (b.checkpoint_id, Some("b".repeat(64))),
            (a.checkpoint_id, Some("a".repeat(64)))
        ]
    );
    assert_eq!(
        journal.restore(RestoreTarget::Head).await.unwrap().cursor,
        c
    );
    assert!(
        SqliteJournal::inspect_request_heads(&path, "foreign".into(), c.checkpoint_id)
            .await
            .is_err()
    );
    assert!(
        SqliteJournal::inspect_request_heads(&path, "session-1".into(), "f".repeat(64))
            .await
            .is_err()
    );
}

fn root() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("microcrab-sqlite-history-{}", uuid::Uuid::new_v4()))
}
fn checkpoint(epoch: u64, label: &str) -> CreatorEnvelope {
    let limits = Limits::default();
    let context = Context::new(label.into(), vec![], limits.max_context_bytes).unwrap();
    let mut snapshot = context.snapshot().unwrap();
    snapshot.epoch = epoch;
    let mut state = SessionState::new(limits);
    state.epoch_id = epoch;
    CreatorEnvelope {
        session_id: "session-1".into(),
        recover: Recover {
            state,
            context: snapshot,
            continuation: None,
            workspace: None,
            cache_report: None,
            agent: None,
            prompt_config: None,
        },
        request_head: None,
        model_selection: None,
        route_witness: None,
        navigation_boundary: None,
    }
}
#[tokio::test]
async fn sqlite_ancestry_inspection_is_read_only_and_rejects_missing_or_foreign_parents() {
    let root = root();
    let database = root.join("store.sqlite");
    let journal = SqliteJournal::open(&database, "session-1".into())
        .await
        .unwrap();
    let a = journal.commit(None, checkpoint(0, "a")).await.unwrap();
    let b = journal
        .commit(Some(a.clone()), checkpoint(0, "b"))
        .await
        .unwrap();
    journal
        .move_head(b.clone(), a.clone(), Travel::Undo)
        .await
        .unwrap();
    let c = journal
        .commit(Some(a.clone()), checkpoint(0, "c"))
        .await
        .unwrap();
    assert_eq!(
        SqliteJournal::inspect_ancestry(&database, "session-1".into(), c.checkpoint_id.clone())
            .await
            .unwrap(),
        vec![c.checkpoint_id.clone(), a.checkpoint_id.clone()]
    );
    assert_eq!(
        journal.restore(RestoreTarget::Head).await.unwrap().cursor,
        c
    );
    assert!(
        SqliteJournal::inspect_ancestry(
            &database,
            "foreign-session".into(),
            c.checkpoint_id.clone()
        )
        .await
        .is_err()
    );
    journal
        .move_head(
            c.clone(),
            b.clone(),
            Travel::To {
                checkpoint_id: b.checkpoint_id.clone(),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        SqliteJournal::inspect_ancestry(&database, "session-1".into(), b.checkpoint_id.clone())
            .await
            .unwrap(),
        vec![b.checkpoint_id.clone(), a.checkpoint_id.clone()]
    );
    // A valid own node can still reference a retained node from another Session.
    use super::incremental::Checkpoint;
    let mut foreign = checkpoint(0, "foreign");
    foreign.session_id = "foreign-session".into();
    let (node, _) = Checkpoint::encode(None, &foreign).unwrap();
    let foreign_id = node.id().unwrap();
    let foreign_cursor = node.cursor(foreign_id.clone());
    let (child, _) = Checkpoint::encode(
        Some((&foreign_cursor, &foreign, node.replay())),
        &checkpoint(0, "foreign-parent"),
    )
    .unwrap();
    let child_id = child.id().unwrap();
    let foreign = node;
    let connection = rusqlite::Connection::open(&database).unwrap();
    for (id, node) in [(&foreign_id, &foreign), (&child_id, &child)] {
        connection
            .execute(
                "INSERT INTO journal_nodes(session_id,id,body) VALUES(?1,?2,?3)",
                rusqlite::params!["session-1", id, canonical_bytes(node).unwrap()],
            )
            .unwrap();
    }
    assert!(
        SqliteJournal::inspect_ancestry(&database, "session-1".into(), child_id)
            .await
            .is_err()
    );
    connection
        .execute(
            "DELETE FROM journal_nodes WHERE session_id=?1 AND id=?2",
            rusqlite::params!["session-1", a.checkpoint_id],
        )
        .unwrap();
    assert!(
        SqliteJournal::inspect_ancestry(&database, "session-1".into(), b.checkpoint_id.clone())
            .await
            .is_err()
    );
    assert!(journal.restore(RestoreTarget::Head).await.is_err());
    journal.close().await.unwrap();
}

#[tokio::test]
async fn sqlite_nodes_match_canonical_hashes_and_branch_travel_survives_reopen() {
    let root = root();
    let database = root.join("store.sqlite");
    let sqlite = SqliteJournal::open(&database, "session-1".into())
        .await
        .unwrap();
    use super::incremental::Checkpoint;
    let original = checkpoint(0, "a");
    let (baseline, _) = Checkpoint::encode(None, &original).unwrap();
    let a = sqlite.commit(None, original.clone()).await.unwrap();
    assert_eq!(a.checkpoint_id, baseline.id().unwrap());
    let second = checkpoint(1, "b");
    let (next_epoch, _) =
        Checkpoint::encode(Some((&a, &original, baseline.replay())), &second).unwrap();
    let b = sqlite.commit(Some(a.clone()), second).await.unwrap();
    assert_eq!(b.checkpoint_id, next_epoch.id().unwrap());
    assert!(
        sqlite
            .commit(Some(a.clone()), checkpoint(2, "stale"))
            .await
            .is_err()
    );
    let target = sqlite.travel(b.clone(), Travel::Undo).await.unwrap();
    assert_eq!(target.cursor, a);
    assert_eq!(sqlite.restore(RestoreTarget::Head).await.unwrap().cursor, b);
    sqlite
        .move_head(b.clone(), a.clone(), Travel::Undo)
        .await
        .unwrap();
    assert_eq!(
        sqlite.travel(a.clone(), Travel::Redo).await.unwrap().cursor,
        b
    );
    let c = sqlite.commit(Some(a), checkpoint(1, "c")).await.unwrap();
    assert_ne!(b.checkpoint_id, c.checkpoint_id);
    assert!(sqlite.travel(c.clone(), Travel::Redo).await.is_err());
    sqlite.close().await.unwrap();
    assert!(sqlite.restore(RestoreTarget::Head).await.is_err());
    let reopened = SqliteJournal::open(&database, "session-1".into())
        .await
        .unwrap();
    assert_eq!(
        reopened.restore(RestoreTarget::Head).await.unwrap().cursor,
        c
    );
    assert_eq!(
        reopened
            .restore(RestoreTarget::Checkpoint {
                checkpoint_id: b.checkpoint_id
            })
            .await
            .unwrap()
            .checkpoint
            .recover
            .state
            .epoch_id,
        1
    );
    reopened.close().await.unwrap();
    std::fs::remove_dir_all(root).unwrap();
}
#[tokio::test]
async fn sqlite_connections_enforce_cas_and_isolate_session_nodes() {
    let root = root();
    let database = root.join("store.sqlite");
    let left = SqliteJournal::open(&database, "session-1".into())
        .await
        .unwrap();
    let right = SqliteJournal::open(&database, "session-1".into())
        .await
        .unwrap();
    let (a, b) = tokio::join!(
        left.commit(None, checkpoint(0, "left")),
        right.commit(None, checkpoint(0, "right"))
    );
    assert_ne!(a.is_ok(), b.is_ok());
    let selected = left.restore(RestoreTarget::Head).await.unwrap();
    let other = SqliteJournal::open(&database, "session-2".into())
        .await
        .unwrap();
    assert!(
        other
            .restore(RestoreTarget::Checkpoint {
                checkpoint_id: selected.cursor.checkpoint_id
            })
            .await
            .is_err()
    );
    assert!(
        other
            .commit(None, checkpoint(0, "wrong owner namespace"))
            .await
            .is_err()
    );
    left.close().await.unwrap();
    right.close().await.unwrap();
    other.close().await.unwrap();
    std::fs::remove_dir_all(root).unwrap();
}
#[tokio::test]
async fn sqlite_coordinator_waits_for_recovered_ack_and_retains_request_anchor() {
    let root = root();
    let database = root.join("store.sqlite");
    let (journal, _) = CreatorJournal::open_sqlite(&database, "session-1".into(), false)
        .await
        .unwrap();
    journal.commit(checkpoint(0, "a").recover).await.unwrap();
    let a = journal.cursor().await.unwrap();
    journal.history_anchor().lock().unwrap().request_head = Some("a".repeat(64));
    journal.commit(checkpoint(1, "b").recover).await.unwrap();
    let b = journal.cursor().await.unwrap();
    let recover = journal.prepare_travel(Travel::Undo).await.unwrap();
    assert_eq!(journal.cursor().await, Some(b));
    journal.recovered(recover).await.unwrap();
    assert_eq!(journal.cursor().await, Some(a));
    assert_eq!(journal.history_anchor().lock().unwrap().request_head, None);
    journal.close().await.unwrap();
    let (restored, recover) = CreatorJournal::open_sqlite(&database, "session-1".into(), true)
        .await
        .unwrap();
    assert_eq!(recover.unwrap().state.epoch_id, 0);
    restored.close().await.unwrap();
    std::fs::remove_dir_all(root).unwrap();
}
#[test]
fn shared_canonical_hash_has_fixed_cross_language_encoding() {
    assert_eq!(
        canonical_bytes(&json!({"z":[2,1],"a":{"y":"é","b":true}})).unwrap(),
        "{\"a\":{\"b\":true,\"y\":\"é\"},\"z\":[2,1]}".as_bytes()
    );
    assert_eq!(
        content_hash(&json!({})).unwrap(),
        "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn sqlite_ancestry_reuses_verified_prefix_and_rechecks_snapshot_version() {
    let root = root();
    let path = root.join("store.sqlite");
    let journal = SqliteJournal::open(&path, "session-1".into())
        .await
        .unwrap();
    let a = journal.commit(None, checkpoint(0, "a")).await.unwrap();
    let b = journal
        .commit(Some(a.clone()), checkpoint(1, "b"))
        .await
        .unwrap();
    let outside = rusqlite::Connection::open(&path).unwrap();
    // Simulate legacy unindexed nodes so the byte-budgeted walk and prefix cache are exercised.
    outside
        .execute("DELETE FROM journal_ancestry_index WHERE session_id='session-1'", [])
        .unwrap();
    let size = |id: &str| -> usize {
        outside
            .query_row(
                "SELECT length(body) FROM journal_nodes WHERE session_id='session-1' AND id=?1",
                [id],
                |row| row.get::<_, u32>(0),
            )
            .unwrap() as usize
    };
    let read = |id: String, budget| {
        SqliteJournal::inspect_metadata(&path, "session-1".into(), id, budget, |_| false)
    };
    assert!(matches!(
        read(b.checkpoint_id.clone(), size(&b.checkpoint_id)).await,
        Err(Error::Limit(_))
    ));
    assert_eq!(
        read(b.checkpoint_id.clone(), size(&a.checkpoint_id))
            .await
            .unwrap()
            .len(),
        2
    );
    assert_eq!(read(b.checkpoint_id.clone(), 0).await.unwrap().len(), 2);
    let c = journal
        .commit(Some(b.clone()), checkpoint(2, "c"))
        .await
        .unwrap();
    // Re-index a and b via warm_ancestry, then delete only c from the index so
    // read(c, size(&c)) exercises prefix reuse + unindexed suffix c.
    SqliteJournal::warm_ancestry(&path, "session-1".into(), b.checkpoint_id.clone())
        .await
        .unwrap();
    outside
        .execute("DELETE FROM journal_ancestry_index WHERE session_id='session-1' AND id=?1", [&c.checkpoint_id])
        .unwrap();
    assert!(matches!(
        read(c.checkpoint_id.clone(), 0).await,
        Err(Error::Limit(_))
    ));
    assert_eq!(
        read(c.checkpoint_id.clone(), size(&c.checkpoint_id))
            .await
            .unwrap()
            .len(),
        3
    );
    journal
        .move_head(
            c,
            a.clone(),
            Travel::To {
                checkpoint_id: a.checkpoint_id.clone(),
            },
        )
        .await
        .unwrap();
    let d = journal
        .commit(Some(a.clone()), checkpoint(3, "d"))
        .await
        .unwrap();
    let selected = read(d.checkpoint_id.clone(), size(&d.checkpoint_id))
        .await
        .unwrap();
    assert_eq!(
        selected.into_iter().map(|node| node.id).collect::<Vec<_>>(),
        vec![d.checkpoint_id.clone(), a.checkpoint_id.clone()]
    );
    assert_eq!(read(d.checkpoint_id.clone(), 0).await.unwrap().len(), 2);
    let mut body: Vec<u8> = outside
        .query_row(
            "SELECT body FROM journal_nodes WHERE session_id='session-1' AND id=?1",
            [&a.checkpoint_id],
            |row| row.get(0),
        )
        .unwrap();
    let text = b"checkpoint";
    let index = body
        .windows(text.len())
        .position(|part| part == text)
        .unwrap();
    body[index] = b'x';
    outside
        .execute(
            "UPDATE journal_nodes SET body=?2 WHERE session_id='session-1' AND id=?1",
            rusqlite::params![a.checkpoint_id, body],
        )
        .unwrap();
    assert!(
        SqliteJournal::inspect_ancestry(&path, "session-1".into(), d.checkpoint_id.clone())
            .await
            .is_err()
    );
    outside
        .execute(
            "DELETE FROM journal_nodes WHERE session_id='session-1' AND id=?1",
            [&a.checkpoint_id],
        )
        .unwrap();
    assert!(
        SqliteJournal::inspect_ancestry(&path, "session-1".into(), d.checkpoint_id)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn sqlite_ancestry_index_survives_cross_session_writes_and_warm_ancestry_indexes_v4() {
    let root = root();
    let path = root.join("store.sqlite");
    let journal = SqliteJournal::open(&path, "session-1".into())
        .await
        .unwrap();
    let mut prev: Option<JournalCursor> = None;
    for turn in 0..4u64 {
        let cursor = journal
            .commit(prev.clone(), checkpoint(turn, &format!("t{turn}")))
            .await
            .unwrap();
        prev = Some(cursor);
    }
    let head = prev.unwrap().checkpoint_id;
    // Simulate legacy unindexed chain + out-of-band writer bumping data_version.
    let outside = rusqlite::Connection::open(&path).unwrap();
    outside
        .execute("DELETE FROM journal_ancestry_index WHERE session_id='session-1'", [])
        .unwrap();
    let indexed = SqliteJournal::warm_ancestry(&path, "session-1".into(), head.clone())
        .await
        .unwrap();
    assert_eq!(indexed, 4);
    // Another session writes to the same SQLite DB, advancing data_version.
    let other = SqliteJournal::open(&path, "session-2".into())
        .await
        .unwrap();
    let mut other_env = checkpoint(0, "other");
    other_env.session_id = "session-2".into();
    other.commit(None, other_env).await.unwrap();
    // Even with a 0-byte hydration budget after data_version changed, the derived index serves all 4 nodes.
    let verified = SqliteJournal::inspect_metadata(&path, "session-1".into(), head, 0, |_| false)
        .await
        .unwrap();
    assert_eq!(verified.len(), 4);
    other.close().await.unwrap();
    journal.close().await.unwrap();
}

#[tokio::test]
async fn sqlite_v6_stores_only_an_epoch_baseline_and_small_item_patches() {
    let root = root();
    let path = root.join("store.sqlite");
    let journal = SqliteJournal::open(&path, "session-dedup".into())
        .await
        .unwrap();
    let mut items = Vec::new();
    let mut prev: Option<JournalCursor> = None;
    for i in 0..20usize {
        items.push(microcrab_session::context::ContentItem::User {
            parts: vec![microcrab_session::protocol::InputPart::Text {
                text: format!("msg-{i}"),
            }],
            envelope: None,
            source: None,
        });
        let mut env = checkpoint(0, &format!("msg-{i}"));
        env.session_id = "session-dedup".into();
        env.recover.context.system = "shared system prompt ".repeat(1024);
        env.recover.context.items = items.clone();
        prev = Some(journal.commit(prev, env).await.unwrap());
    }
    let head_cursor = prev.unwrap();
    let restored = journal.restore(RestoreTarget::Head).await.unwrap();
    assert_eq!(restored.cursor, head_cursor);
    assert_eq!(restored.checkpoint.recover.context.items.len(), 20);
    let conn = rusqlite::Connection::open(&path).unwrap();
    let max_node_bytes: i64 = conn
        .query_row(
            "SELECT MAX(length(body)) FROM journal_nodes WHERE session_id='session-dedup'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(
        max_node_bytes < 2048,
        "v6 header node should be compact, got {max_node_bytes} bytes"
    );
    let (payloads, bytes): (i64, i64) = conn.query_row(
        "SELECT COUNT(*), SUM(length(body)) FROM journal_blobs WHERE session_id='session-dedup'",
        [], |row| Ok((row.get(0)?, row.get(1)?)),
    ).unwrap();
    assert_eq!(payloads, 20);
    assert!(
        bytes < 80 * 1024,
        "baseline plus 19 patches consumed {bytes} bytes"
    );
    journal.close().await.unwrap();
}
