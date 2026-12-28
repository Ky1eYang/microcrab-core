use super::*;

#[test]
fn graph_fork_keeps_original_ids_and_rejects_tampered_certificates() {
    let mut original = DisplayGraph::empty(DisplayScope::new("owner", "root", "source"));
    let mut row = record(1, "a", "thought");
    original.decorate(&mut row, 1).unwrap();
    original.apply(&row).unwrap();
    original
        .apply(&ArchiveRecord {
            sequence: 2,
            attempt_id: "projection".into(),
            event: json!({"phase":"display_projection_unavailable","reason":"canonical_source_read_failed"}),
        })
        .unwrap();
    let id = original.selected_head.clone().unwrap();
    let mut imported = DisplayGraph::empty(DisplayScope::new("owner", "fork", "fork"));
    let event = original.import_event().unwrap();
    let certificate = ArchiveRecord {
        sequence: 1,
        attempt_id: "fork".into(),
        event: event.clone(),
    };
    let mut corrupt = certificate.clone();
    corrupt.event["import"]["blocks"][0]["identity_scope"]["session"] = json!("other");
    assert!(imported.apply(&corrupt).is_err());
    imported.apply(&certificate).unwrap();
    assert_eq!(imported.selected_head.as_deref(), Some(id.as_str()));
    assert_eq!(imported.blocks[&id], original.blocks[&id]);
    assert!(imported.projection_incomplete);
    let mut next = record(2, "b", "new fork content");
    imported.decorate(&mut next, 2).unwrap();
    imported.apply(&next).unwrap();
    let head = imported.selected_head.clone().unwrap();
    assert_eq!(
        imported.blocks[&head].parent_block_id.as_deref(),
        Some(id.as_str())
    );
    let mut nested = DisplayGraph::empty(DisplayScope::new("owner", "nested", "nested"));
    nested
        .apply(&ArchiveRecord {
            sequence: 1,
            attempt_id: "nested".into(),
            event: imported.import_event().unwrap(),
        })
        .unwrap();
    assert_eq!(nested.blocks[&id], original.blocks[&id]);
    assert_eq!(nested.selected_head.as_deref(), Some(head.as_str()));
    assert!(nested.projection_incomplete);
}

#[test]
fn graph_navigation_fences_and_immutable_node_metadata() {
    let mut graph = DisplayGraph::empty(DisplayScope::new("owner", "root", "session"));
    let mut first = record(1, "attempt", "中文");
    graph.decorate(&mut first, 1).unwrap();
    graph.apply(&first).unwrap();
    let mut next = record(2, "attempt", "tail");
    graph.decorate(&mut next, 2).unwrap();
    for field in [
        "block_id",
        "parent_block_id",
        "block_type",
        "content_ref",
        "timestamp_ms",
        "sequence",
    ] {
        let mut corrupt = next.clone();
        corrupt.event["display_block"][field] = json!("changed");
        assert!(
            graph.validate(&corrupt).is_err(),
            "accepted mutation of {field}"
        );
    }
    let mut intent = ArchiveRecord {
        sequence: 2,
        attempt_id: "travel-a".into(),
        event: json!({"phase":"selection_intent","selected_head":graph.selected_head}),
    };
    graph.apply(&intent).unwrap();
    assert!(graph.pending_selection.is_some());
    intent.sequence = 3;
    intent.attempt_id = "travel-b".into();
    graph.apply(&intent).unwrap();
    let mut finish = ArchiveRecord {
        sequence: 4,
        attempt_id: "travel-b".into(),
        event: json!({"phase":"selection_abort"}),
    };
    graph.apply(&finish).unwrap();
    assert!(
        graph.pending_selection.is_some(),
        "a sibling certificate cleared an outstanding intent"
    );
    finish.sequence = 5;
    finish.attempt_id = "travel-a".into();
    graph.apply(&finish).unwrap();
    assert!(graph.pending_selection.is_none());
}

#[test]
fn graph_legacy_content_is_explicit_and_does_not_invent_nodes() {
    let mut graph = DisplayGraph::empty(DisplayScope::new("owner", "root", "session"));
    graph
        .apply(&record(1, "legacy", "historical body"))
        .unwrap();
    assert_eq!(graph.legacy_content_records, 1);
    assert!(graph.blocks.is_empty());
    assert!(graph.selected_head.is_none());
}

#[test]
fn graph_open_offsets_and_historical_checkpoint_import_truncate_future_blocks() {
    let mut graph = DisplayGraph::empty(DisplayScope::new("owner", "root", "source"));
    let mut d1 = record(1, "turn-1", "hello ");
    d1.event["stream_offset"] = json!(0);
    graph.decorate(&mut d1, 1).unwrap();
    graph.apply(&d1).unwrap();
    assert_eq!(
        graph
            .open_offsets()
            .unwrap()
            .get("turn-1")
            .and_then(|m| m.get("reasoning")),
        Some(&6)
    );
    let mut d2 = record(2, "turn-1", "world");
    d2.event["stream_offset"] = json!(6);
    graph.decorate(&mut d2, 2).unwrap();
    graph.apply(&d2).unwrap();
    assert_eq!(
        graph
            .open_offsets()
            .unwrap()
            .get("turn-1")
            .and_then(|m| m.get("reasoning")),
        Some(&11)
    );
    graph
        .apply(&ArchiveRecord {
            sequence: 3,
            attempt_id: "turn-1".into(),
            event: json!({"phase":"validated"}),
        })
        .unwrap();
    assert!(graph.open_offsets().unwrap().is_empty());
    let turn1_head = graph.selected_head.clone().unwrap();
    graph
        .apply(&ArchiveRecord {
            sequence: 4,
            attempt_id: "turn-1".into(),
            event: json!({"phase":"display_checkpoint","checkpoint_id":"cp1","selected_head":turn1_head}),
        })
        .unwrap();
    assert_eq!(
        graph.checkpoint_head("cp1"),
        Some(Some(turn1_head.as_str()))
    );

    let mut d3 = record(5, "turn-2", "future thought");
    d3.event["stream_offset"] = json!(0);
    graph.decorate(&mut d3, 5).unwrap();
    graph.apply(&d3).unwrap();
    let turn2_head = graph.selected_head.clone().unwrap();
    assert_ne!(turn1_head, turn2_head);

    let truncated_event = graph
        .import_event_for_head(graph.checkpoint_head("cp1").unwrap(), 5)
        .unwrap();
    let mut imported = DisplayGraph::empty(DisplayScope::new("owner", "fork", "fork"));
    imported
        .apply(&ArchiveRecord {
            sequence: 1,
            attempt_id: "fork".into(),
            event: truncated_event,
        })
        .unwrap();
    assert_eq!(imported.selected_head.as_deref(), Some(turn1_head.as_str()));
    assert_eq!(imported.blocks.len(), 1);
    assert!(!imported.blocks.contains_key(&turn2_head));
}
