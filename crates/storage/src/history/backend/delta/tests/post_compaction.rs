use super::*;

fn mounted_checkpoint(live: &Context, summary: &str, inline: &str) -> CreatorEnvelope {
    let mut point = checkpoint(live);
    point.session_id = "frame-b".into();
    let mut state = serde_json::to_value(&point.recover.state).unwrap();
    state["dynamic_reference_mounts"] = json!([
        {"kind":"inline","target_kind":"notes","title":"first","media_type":"text/plain","content":inline},
        {"kind":"host","target_kind":"notes","path":"synthetic/guide.md"},
        {"kind":"inline","target_kind":"notes","title":"shared","media_type":"text/plain","content":summary},
        {"kind":"inline","target_kind":"notes","title":"second","media_type":"text/plain","content":inline}
    ]);
    point.recover.state = serde_json::from_value(state).unwrap();
    point
}

fn compacted(summary: &str) -> Context {
    let mut live = Context::new("sys".into(), vec![], Limits::default().max_context_bytes).unwrap();
    live.admit_user("before", &json!({})).unwrap();
    live.compact_baseline(summary.to_owned(), &json!({}))
        .unwrap();
    live
}

#[test]
fn summary_and_mounted_text_share_segments_and_only_edits_resubmit_bytes() {
    let summary = "summary\n".repeat(1024);
    let inline = "reference\n".repeat(1024);
    let live = compacted(&summary);
    let mut first = mounted_checkpoint(&live, &summary, &inline);
    let prefix = Prefix::extract(&mut first);
    let mut segments = Segments::default();
    let initial = Metadata::detach(&mut first, None, &mut segments).unwrap();
    for item in prefix.items.iter() {
        ItemRef::store(item, &mut segments).unwrap();
    }
    let bytes = segments.into_bytes();
    for body in [&summary, &inline] {
        assert_eq!(
            bytes
                .iter()
                .filter(|b| b.as_slice() == body.as_bytes())
                .count(),
            1
        );
    }
    assert!(!initial.shell.contains("dynamic_reference_mounts"));
    assert!(!initial.shell.contains("summary\\nsummary"));
    for text in [inline.as_str(), "edited"] {
        let mut point = mounted_checkpoint(&live, &summary, text);
        Prefix::extract(&mut point);
        let mut batch = Segments::default();
        let metadata = Metadata::detach(&mut point, Some(&initial), &mut batch).unwrap();
        assert_eq!(metadata.shell, initial.shell);
        let bytes = batch.into_bytes();
        if text == inline {
            assert_eq!(metadata.refs, initial.refs);
            assert!(bytes.is_empty());
        } else {
            assert_ne!(metadata.refs.mounts, initial.refs.mounts);
            assert_eq!(
                bytes.len(),
                2,
                "one edited body and one mount descriptor list"
            );
            assert!(bytes.iter().any(|v| v.as_slice() == text.as_bytes()));
        }
    }
}

pub(super) async fn verify(storage: &Arc<dyn crate::ir::RuntimeStoragePort>) {
    let summary = "history summary\n".repeat(16_384);
    let inline = "mounted reference\n".repeat(8192);
    let mut live = compacted(&summary);
    let journal = RuntimeJournalBackend::new(storage.clone(), "owner", "frame-b");
    let first = mounted_checkpoint(&live, &summary, &inline);
    let mut cursor = journal
        .commit_with_mutations(None, first, vec![])
        .await
        .unwrap();
    let (mut previous, baseline) = journal
        .frame(Digest32::from_hex(&cursor.checkpoint_id).unwrap())
        .await
        .unwrap();
    assert_eq!(
        baseline.metadata.refs.compaction_summary,
        Some(Digest32::of_bytes(summary.as_bytes()))
    );
    let manifest = baseline.metadata.refs.mounts.unwrap();
    let domain = journal.domain();
    let descriptors = storage.get_bytes(&domain, manifest).await.unwrap().unwrap();
    assert!(descriptors.len() < 4096);
    let mounts: serde_json::Value = serde_json::from_slice(&descriptors).unwrap();
    for (index, body) in [(0, &inline), (2, &summary), (3, &inline)] {
        let digest = Digest32::of_bytes(body.as_bytes());
        assert_eq!(mounts[index]["content"], json!(digest));
        assert_eq!(
            storage.get_bytes(&domain, digest).await.unwrap().unwrap(),
            body.as_bytes()
        );
    }
    for n in 0..4 {
        let kept = live.items().len();
        live.admit_user(format!("fixed-{n}"), &json!({})).unwrap();
        let point = mounted_checkpoint(&live, &summary, &inline);
        let expected = serde_json::to_vec(&point).unwrap();
        cursor = journal
            .commit_with_mutations(Some(cursor), point, vec![])
            .await
            .unwrap();
        let node = Digest32::from_hex(&cursor.checkpoint_id).unwrap();
        let (row, mut frame) = journal.frame(node).await.unwrap();
        assert!(!frame.reset);
        assert_eq!(frame.keep, kept);
        assert_eq!(frame.metadata.refs, baseline.metadata.refs);
        let submitted = row.replay_bytes.checked_sub(previous.replay_bytes).unwrap();
        assert!(
            submitted < 16 * 1024,
            "append {n} resubmitted {submitted} bytes"
        );
        previous = row;
        let cold = RuntimeJournalBackend::new(storage.clone(), "owner", "frame-b");
        let restored = cold.load_point(node).await.unwrap();
        assert_eq!(serde_json::to_vec(&restored.checkpoint).unwrap(), expected);
        let mut flush = restored.checkpoint;
        flush.navigation_boundary = Some(NavigationBoundary::Internal);
        assert_eq!(
            cold.commit_with_mutations(Some(cursor.clone()), flush, vec![])
                .await
                .unwrap(),
            cursor
        );
        if n == 0 {
            frame.metadata.refs.compaction_summary = None;
            assert!(
                frame
                    .metadata
                    .decode(storage.as_ref(), &domain)
                    .await
                    .is_err()
            );
        } else if n == 1 {
            frame.metadata.refs.mounts = Some(Digest32::of_bytes(b"missing manifest"));
            assert!(
                frame
                    .metadata
                    .decode(storage.as_ref(), &domain)
                    .await
                    .is_err()
            );
        }
    }
}
