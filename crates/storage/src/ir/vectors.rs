//! Pure `RuntimeStoragePort` contract vectors against `MemoryStorageInstance`.
//! Server-domain vectors live alongside the Apps memory storage implementation.

use super::contracts::*;
use super::memory::MemoryStorageInstance;
use super::types::*;

fn seed_session(store: &MemoryStorageInstance, owner: &str, sid: &str) {
    store
        .ensure_ephemeral_session(SessionScope {
            owner: owner.into(),
            root_session: sid.into(),
            session_id: sid.into(),
            parent_session: None,
            project_id: None,
        })
        .expect("seed ephemeral session");
}

#[tokio::test]
async fn memory_rejects_restart_durability() {
    let store = MemoryStorageInstance::new("ns-mem", 1024);
    assert!(!store.is_durable().await);
    let err = store
        .require_restart_durability()
        .await
        .expect_err("must reject");
    assert!(matches!(err, StoreError::NotDurable(_)));
}

#[tokio::test]
async fn injected_consumer_compiles_without_concrete_backend_imports() {
    async fn consumer<S: RuntimeStoragePort>(store: &S) -> StoreResult<StoreMeta> {
        store.meta().await
    }
    let store = MemoryStorageInstance::new("ns-generic", 1024);
    let meta = consumer(&store).await.expect("meta");
    assert_eq!(meta.namespace, "ns-generic");
}

#[tokio::test]
async fn head_aba_fencing_and_persistent_linked_redo_stack() {
    let store = MemoryStorageInstance::new("ns-journal", 1024);
    let owner = OwnerScope::new("alice").expect("owner");
    seed_session(&store, "alice", "s1");

    let mk_node = |tag: &[u8], parent: Option<Digest32>| HistoryNodeEntry {
        owner: "alice".into(),
        session_id: "s1".into(),
        node: Digest32::of_bytes(tag),
        parent_node: parent,
        epoch: 0,
        request_head: None,
        kind: HistoryNodeKind::SessionPatch,
        payload: Digest32::of_bytes(tag),
        header_bytes: b"{}".to_vec(),
        replay_nodes: 1,
        replay_bytes: tag.len() as u64,
    };

    let n_a = mk_node(b"A", None);
    let n_b = mk_node(b"B", Some(n_a.node));
    let n_c = mk_node(b"C", Some(n_b.node));

    for (cid, rev, sel, node, payload, redo) in [
        (
            "c1",
            0,
            None,
            n_a.clone(),
            b"A".as_slice(),
            RedoUpdate::Keep,
        ),
        (
            "c2",
            1,
            Some(n_a.node),
            n_b.clone(),
            b"B".as_slice(),
            RedoUpdate::Keep,
        ),
        (
            "c3",
            2,
            Some(n_b.node),
            n_c.clone(),
            b"C".as_slice(),
            RedoUpdate::Keep,
        ),
        (
            "undo1",
            3,
            Some(n_c.node),
            n_b.clone(),
            b"B".as_slice(),
            RedoUpdate::Push(n_c.node),
        ),
        (
            "undo2",
            4,
            Some(n_b.node),
            n_a.clone(),
            b"A".as_slice(),
            RedoUpdate::Push(n_b.node),
        ),
    ] {
        store
            .commit_history(HistoryCommit {
                owner: "alice".into(),
                session_id: "s1".into(),
                commit_id: cid.into(),
                op_id: None,
                step: 0,
                input_hash: node.node,
                expected_rev: rev,
                expected_selected: sel,
                node,
                segments: Vec::new(),
                payload_bytes: payload.to_vec(),
                action: "commit".into(),
                travel: None,
                redo_update: redo,
            })
            .await
            .expect(cid);
    }

    assert_eq!(
        store.get_redo_stack(&owner, "s1", 10).await.expect("redo"),
        vec![n_b.node, n_c.node]
    );

    // Same selected node A, stale revision 1 must fail ABA fencing.
    let stale = store
        .commit_history(HistoryCommit {
            owner: "alice".into(),
            session_id: "s1".into(),
            commit_id: "stale-aba".into(),
            op_id: None,
            step: 0,
            input_hash: n_a.node,
            expected_rev: 1,
            expected_selected: Some(n_a.node),
            node: n_a.clone(),
            segments: Vec::new(),
            payload_bytes: b"A".to_vec(),
            action: "commit".into(),
            travel: None,
            redo_update: RedoUpdate::Keep,
        })
        .await
        .expect_err("ABA mismatch must conflict");
    assert!(matches!(stale, StoreError::Conflict(_)));

    // Redo pops top in O(1).
    store
        .commit_history(HistoryCommit {
            owner: "alice".into(),
            session_id: "s1".into(),
            commit_id: "redo1".into(),
            op_id: None,
            step: 0,
            input_hash: n_b.node,
            expected_rev: 5,
            expected_selected: Some(n_a.node),
            node: n_b,
            segments: Vec::new(),
            payload_bytes: b"B".to_vec(),
            action: "redo".into(),
            travel: None,
            redo_update: RedoUpdate::Pop,
        })
        .await
        .expect("redo1");
    assert_eq!(
        store.get_redo_stack(&owner, "s1", 10).await.expect("redo"),
        vec![n_c.node]
    );
}

#[tokio::test]
async fn inbox_ordered_admission_and_consumption_are_o1_even_at_depth_1000() {
    let store = MemoryStorageInstance::new("ns-inbox", 1024);
    let owner = OwnerScope::new("alice").expect("owner");
    seed_session(&store, "alice", "s1");
    store
        .init_agent(&owner, "s1", "agt_1".into())
        .await
        .expect("init");

    let shared_carrier = b"same-carrier-body".to_vec();
    for i in 1..=1000u64 {
        let out = store
            .admit_message(
                &owner,
                "s1",
                "agt_1",
                format!("msg-{i}"),
                Digest32::of_bytes(format!("in-{i}").as_bytes()),
                &shared_carrier,
                None,
            )
            .await
            .expect("admit");
        assert_eq!(out.value.1.ordinal, i);
        assert_eq!(out.value.0.rev, i);
        assert_eq!(out.writes.rows_inserted, if i == 1 { 2 } else { 1 });
        assert_eq!(out.writes.rows_updated, 1);
        if i > 1 {
            assert_eq!(out.writes.content_manifests_added, 0);
            assert_eq!(out.writes.content_reused_hits, 1);
        }
    }

    let consumed = store
        .consume_message(&owner, "s1", "msg-1", 1000)
        .await
        .expect("consume");
    assert_eq!(consumed.value.1.status, InboxStatus::Consumed);
    assert!(consumed.value.1.carrier.is_none());
    assert_eq!(consumed.writes.rows_updated, 2);

    let replayed = store
        .consume_message(&owner, "s1", "msg-1", 1000)
        .await
        .expect("replay");
    assert!(replayed.replayed);
    assert!(replayed.writes.is_zero_business_write());
}

#[tokio::test]
async fn content_chunking_dedup_and_scope_isolation() {
    let f = 64usize;
    let store = MemoryStorageInstance::new("ns-content", f);
    seed_session(&store, "alice", "s1");
    seed_session(&store, "alice", "s2");
    seed_session(&store, "bob", "s3");

    let d_s1 = ContentDomain::Session {
        owner: "alice".into(),
        session_id: "s1".into(),
    };
    let d_s2 = ContentDomain::Session {
        owner: "alice".into(),
        session_id: "s2".into(),
    };
    let d_lib = ContentDomain::OwnerLibrary {
        owner: "alice".into(),
    };

    for (len, expected_chunks) in [(0, 0), (f - 1, 0), (f, 0), (f + 1, 2), (f * 3 + 5, 4)] {
        let data = vec![0x42u8; len];
        let out = store.put_bytes(&d_s1, &data).await.expect("put");
        assert_eq!(out.value.length, len as u64);
        assert_eq!(
            store
                .chunk_count(&d_s1, out.value.digest)
                .await
                .expect("chunks"),
            Some(expected_chunks)
        );
        assert_eq!(
            store.get_bytes(&d_s1, out.value.digest).await.expect("get"),
            Some(data)
        );
    }

    let shared_body = vec![0x7au8; f * 2 + 7];
    let before = store.content_manifest_count(&d_s1);
    let first = store.put_bytes(&d_s1, &shared_body).await.expect("first");
    assert_eq!(store.content_manifest_count(&d_s1), before + 1);
    for _ in 0..99 {
        let hit = store.put_bytes(&d_s1, &shared_body).await.expect("hit");
        assert!(hit.replayed);
        assert!(hit.writes.is_zero_business_write());
        assert_eq!(hit.writes.content_reused_hits, 1);
    }
    assert_eq!(store.content_manifest_count(&d_s1), before + 1);

    assert!(
        store
            .get_bytes(&d_s2, first.value.digest)
            .await
            .expect("s2")
            .is_none()
    );
    assert!(
        store
            .get_bytes(&d_lib, first.value.digest)
            .await
            .expect("lib")
            .is_none()
    );

    let d_bob_spoof = ContentDomain::Session {
        owner: "bob".into(),
        session_id: "s1".into(),
    };
    assert!(
        store
            .get_bytes(&d_bob_spoof, first.value.digest)
            .await
            .expect("non-leaking cross-owner read")
            .is_none()
    );
    let err = store
        .put_bytes(&d_bob_spoof, b"spoof")
        .await
        .expect_err("denied cross-owner write");
    assert!(matches!(err, StoreError::DeniedScope(_)));
}
