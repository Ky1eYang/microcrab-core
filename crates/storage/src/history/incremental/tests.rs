use super::*;
use serde_json::json;

#[test]
fn patch_preserves_null_removal_and_ordered_array_boundaries() {
    let before = json!({"removed":null,"lhs":[0,1,2,3],"state":{"a":null,"b":2}});
    let after = json!({"lhs":[0,8,9,3],"state":{"a":4},"added":null});
    let delta = Change::between(&before, &after).unwrap();
    let serialized = canonical_bytes(&delta).unwrap();
    let mut reconstructed = before;
    serde_json::from_slice::<Change>(&serialized)
        .unwrap()
        .apply(&mut reconstructed)
        .unwrap();
    assert_eq!(reconstructed, after);
}

#[test]
fn patch_rejects_invalid_array_splice() {
    let mut target = json!([0, 1]);
    for (length, start, delete) in [(1, 1, 0), (2, 3, 0), (2, usize::MAX, 1)] {
        let change = Change::Array {
            length,
            start,
            delete,
            insert: vec![],
        };
        assert!(change.apply(&mut target).is_err());
        assert_eq!(target, json!([0, 1]));
    }
}

#[test]
fn replay_accepts_a_chain_longer_than_the_former_node_limit() {
    use microcrab_session::{Limits, SessionState, context::Context};
    let limits = Limits::default();
    let make = |ordinal: usize| CreatorEnvelope {
        session_id: "long-chain".into(),
        recover: Recover {
            state: SessionState::new(limits.clone()),
            context: Context::new(
                format!("system {ordinal}"),
                vec![],
                limits.max_context_bytes,
            )
            .unwrap()
            .snapshot()
            .unwrap(),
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
    };
    let mut nodes = BTreeMap::new();
    let mut blobs = BTreeMap::new();
    let mut previous: Option<(JournalCursor, CreatorEnvelope, Replay)> = None;
    let limit = 64 * 1024;
    for ordinal in 0..=MAX_NODES {
        let next = make(ordinal);
        let parent = previous
            .as_ref()
            .map(|(cursor, envelope, replay)| (cursor, envelope, *replay));
        let (node, payload) = Checkpoint::encode(parent, &next).unwrap();
        let id = node.id().unwrap();
        let header = canonical_bytes(&node).unwrap();
        nodes.insert(id.clone(), header);
        blobs.insert(node.payload_digest().to_owned(), payload);
        previous = Some((node.cursor(id), next, node.replay()));
    }
    let (head, expected, _) = previous.unwrap();
    let load = |map: &BTreeMap<String, Vec<u8>>, id: &str, max: usize| {
        let bytes = &map[id];
        assert!(bytes.len() <= max);
        Ok(bytes.clone())
    };
    let restored = restore(
        &head.checkpoint_id,
        &head.session_id,
        limit,
        |id, max| load(&nodes, id, max),
        |id, max| load(&blobs, id, max),
    )
    .unwrap();
    assert_eq!(
        restored.checkpoint.recover.context.system,
        expected.recover.context.system
    );
    assert_eq!(restored.cursor, head);
}

#[test]
fn journal_ancestry_undo_and_cold_reopen_cross_4096_in_o_log_n() {
    use microcrab_session::{Limits, SessionState, context::Context};
    use std::cell::Cell;

    let limits = Limits::default();
    let make = |ordinal: usize| CreatorEnvelope {
        session_id: "o-log-n-chain".into(),
        recover: Recover {
            state: SessionState::new(limits.clone()),
            context: Context::new(
                format!("system {ordinal}"),
                vec![],
                limits.max_context_bytes,
            )
            .unwrap()
            .snapshot()
            .unwrap(),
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
    };
    let mut nodes = BTreeMap::new();
    let mut blobs = BTreeMap::new();
    let mut previous: Option<(JournalCursor, CreatorEnvelope, Replay)> = None;
    let limit = 64 * 1024;
    for ordinal in 0..4_100usize {
        let next = make(ordinal);
        let parent = previous
            .as_ref()
            .map(|(cursor, envelope, replay)| (cursor, envelope, *replay));
        let (node, payload) = Checkpoint::encode(parent, &next).unwrap();
        let id = node.id().unwrap();
        let header = canonical_bytes(&node).unwrap();
        nodes.insert(id.clone(), header);
        blobs.insert(node.payload_digest().to_owned(), payload);
        previous = Some((node.cursor(id), next, node.replay()));
    }
    let (head, expected, _) = previous.unwrap();
    let node_loads = Cell::new(0usize);
    let restored = restore(
        &head.checkpoint_id,
        &head.session_id,
        limit,
        |id, max| {
            node_loads.set(node_loads.get() + 1);
            let bytes = &nodes[id];
            assert!(bytes.len() <= max);
            Ok(bytes.clone())
        },
        |id, max| {
            let bytes = &blobs[id];
            assert!(bytes.len() <= max);
            Ok(bytes.clone())
        },
    )
    .unwrap();
    assert!(
        node_loads.get() <= SKIP_BASELINE_INTERVAL as usize + 1,
        "SkipBaseline cold reopen loaded {} nodes for 4,100-node chain",
        node_loads.get()
    );
    assert_eq!(restored.checkpoint.recover.context.system, expected.recover.context.system);
    assert_eq!(restored.cursor, head);

    // Verify > 8 concurrent scopes never return Busy.
    let scopes: super::super::ancestry::Scopes<usize, Vec<String>> = Default::default();
    let held: Vec<_> = (0..16).map(|k| scopes.get(k).unwrap()).collect();
    assert_eq!(held.len(), 16);
}
