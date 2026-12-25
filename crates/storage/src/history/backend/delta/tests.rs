use super::*;
use microcrab_protocol::ToolDefinition;
use microcrab_session::context::system::PromptConfig;
use microcrab_session::{Limits, NavigationBoundary, Recover, SessionState, context::Context};
use serde_json::json;

mod post_compaction;

fn checkpoint(ctx: &Context) -> CreatorEnvelope {
    CreatorEnvelope {
        session_id: "frame-a".into(),
        recover: Recover {
            prompt_config: None,
            state: SessionState::new(Limits::default()),
            context: ctx.snapshot().unwrap(),
            continuation: None,
            workspace: None,
            cache_report: None,
            agent: None,
        },
        request_head: None,
        model_selection: None,
        route_witness: None,
        navigation_boundary: Some(NavigationBoundary::InterTurn),
    }
}

#[test]
fn sibling_replacement_retains_only_identical_items() {
    let mut first = Context::new("sys".into(), vec![], 1 << 20).unwrap();
    for n in 0..64 {
        first.admit_user("prior", &json!({"n":n})).unwrap();
    }
    let base = first.snapshot().unwrap();
    let mut other = first.clone();
    first.admit_user("provisional", &json!({"n":64})).unwrap();
    other.admit_user("settled", &json!({"n":64})).unwrap();
    let old = first.snapshot().unwrap();
    let new = other.snapshot().unwrap();
    let (keep, tail) = item_delta(&old.items, &new.items).unwrap();
    assert_eq!(keep, base.items.len() + 1);
    assert_eq!(tail.len(), 1);
    let mut restored = old.items[..keep].to_vec();
    restored.extend_from_slice(tail);
    assert_eq!(
        serde_json::to_vec(&restored).unwrap(),
        serde_json::to_vec(&new.items).unwrap()
    );
    let cold: SnapshotItems =
        serde_json::from_slice(&serde_json::to_vec(&new.items).unwrap()).unwrap();
    assert_eq!(item_delta(&old.items, &cold).unwrap(), (keep, tail));
}

#[test]
fn repeated_tool_output_is_stored_once_across_distinct_call_ids() {
    let body = "reusable tool output\n".repeat(256);
    let mut segments = Segments::default();
    let mut identities = HashSet::new();
    for id in 0..100 {
        let item = ContentItem::Tool {
            call_id: format!("call-{id}"),
            content: body.clone(),
            parts: Vec::new(),
        };
        let ItemRef::Segmented(digest) = ItemRef::store(&item, &mut segments).unwrap() else {
            panic!("tool output should be referenced independently of its call ID");
        };
        assert!(identities.insert(digest));
    }
    let payloads = segments.into_bytes();
    assert_eq!(payloads.len(), 101);
    assert_eq!(
        payloads
            .iter()
            .filter(|bytes| bytes.as_slice() == body.as_bytes())
            .count(),
        1
    );
}

fn live_with_catalog() -> Context {
    Context::new(
        "immutable system text".repeat(256),
        vec![ToolDefinition {
            name: "current".into(),
            description: "stable tool description".repeat(256),
            parameters: json!({"type":"object"}),
            attachment_types: Vec::new(),
        }],
        Limits::default().max_context_bytes,
    )
    .unwrap()
}

#[test]
fn unchanged_metadata_bodies_are_never_resubmitted_on_append() {
    let mut live = live_with_catalog();
    let inventory = json!([{"name":"current","policy":"allow","details":"policy".repeat(1024)}]);
    live.admit_user("input", &json!({"permission":inventory}))
        .unwrap();
    let mut sample = checkpoint(&live);
    sample.recover.prompt_config = Some(PromptConfig::default());
    Prefix::extract(&mut sample);
    let mut first = Segments::default();
    let baseline = Metadata::detach(&mut sample.clone(), None, &mut first).unwrap();
    assert_eq!(first.into_bytes().len(), 4);
    assert!(!baseline.shell.contains("immutable system text"));
    assert!(!baseline.shell.contains("stable tool description"));
    assert!(!baseline.shell.contains("policypolicy"));
    let mut next = Segments::default();
    let equal = Metadata::detach(&mut sample.clone(), Some(&baseline), &mut next).unwrap();
    assert_eq!(equal.refs, baseline.refs);
    assert!(next.into_bytes().is_empty());
    sample.recover.prompt_config.as_mut().unwrap().client_prompt = "edited".into();
    let mut changed = Segments::default();
    let changed_head = Metadata::detach(&mut sample, Some(&baseline), &mut changed).unwrap();
    assert_eq!(changed_head.shell, baseline.shell);
    assert_ne!(changed_head.refs, baseline.refs);
    assert_eq!(changed.into_bytes().len(), 1);
}

#[test]
fn checkpoint_rejects_duplicate_or_inconsistent_deltas() {
    let mut ids: SnapshotCallIds = ["retained".to_string()].into_iter().collect();
    assert!(apply_call_additions(&mut ids, vec!["retained".into()]).is_err());
    assert!(apply_call_additions(&mut ids, vec!["a".into(), "a".into()]).is_err());
    assert!(apply_call_additions(&mut ids, vec!["b".into(), "a".into()]).is_err());
    assert!(patch(&mut vec![0], 1, vec![(0, 1), (0, 2)]).is_err());
    assert!(patch(&mut vec![0], 3, vec![(2, 1)]).is_err());
    assert!(apply_pending_delta(&mut Vec::new(), vec![], vec!["absent".into()], None).is_err());
}

#[test]
fn only_an_unchanged_internal_flush_can_reuse_a_different_boundary() {
    let live = Context::new("sys".into(), vec![], Limits::default().max_context_bytes).unwrap();
    let mut current = checkpoint(&live);
    Prefix::extract(&mut current);
    let prior = serde_json::to_vec(&current).unwrap();
    current.navigation_boundary = Some(NavigationBoundary::Internal);
    let encoded = serde_json::to_vec(&current).unwrap();
    assert!(unchanged_metadata(&prior, &encoded, &mut current).unwrap());
    assert_eq!(serde_json::to_vec(&current).unwrap(), encoded);
    current.request_head = Some("a".repeat(64));
    let changed = serde_json::to_vec(&current).unwrap();
    assert!(!unchanged_metadata(&prior, &changed, &mut current).unwrap());
    assert_eq!(serde_json::to_vec(&current).unwrap(), changed);
    current.request_head = None;
    current.navigation_boundary = Some(NavigationBoundary::EpochInitial);
    let changed = serde_json::to_vec(&current).unwrap();
    assert!(!unchanged_metadata(&prior, &changed, &mut current).unwrap());
}

#[tokio::test]
async fn memory_reconstructs_scoped_journal_and_audit_bodies() {
    use crate::audit::{AuditHandle, AuditScope};
    use crate::ir::{
        MemoryStorageInstance, RuntimeStoragePort, SessionScope, StreamKey, StreamKind,
    };
    let memory = Arc::new(MemoryStorageInstance::new("frames", 65536));
    for sid in ["frame-a", "frame-b"] {
        memory
            .ensure_ephemeral_session(SessionScope {
                owner: "owner".into(),
                root_session: sid.into(),
                session_id: sid.into(),
                parent_session: None,
                project_id: None,
            })
            .unwrap();
    }
    let storage: Arc<dyn RuntimeStoragePort> = memory;
    let journal = RuntimeJournalBackend::new(storage.clone(), "owner", "frame-a");
    let body = "reusable text\n".repeat(330);
    let digest = Digest32::of_bytes(body.as_bytes());
    let mut live = live_with_catalog();
    let inventory = json!([{"policy":"fixed".repeat(1024)}]);
    live.admit_user(body.clone(), &json!({"n":0,"permission":inventory}))
        .unwrap();
    let mut first = checkpoint(&live);
    first.recover.prompt_config = Some(PromptConfig::default());
    first.recover.context.historical_tools.insert(
        0,
        vec![ToolDefinition {
            name: "archived".into(),
            description: "catalog".repeat(4096),
            parameters: json!({"type":"object"}),
            attachment_types: Vec::new(),
        }],
    );
    let cursor = journal
        .commit_with_mutations(None, first.clone(), vec![])
        .await
        .unwrap();
    let mut flush = first.clone();
    flush.navigation_boundary = Some(NavigationBoundary::Internal);
    assert_eq!(
        journal
            .commit_with_mutations(Some(cursor.clone()), flush, vec![])
            .await
            .unwrap(),
        cursor
    );
    live.admit_user(body.clone(), &json!({"n":1,"permission":inventory}))
        .unwrap();
    let mut second = checkpoint(&live);
    second.recover.prompt_config = first.recover.prompt_config.clone();
    second.navigation_boundary = Some(NavigationBoundary::Internal);
    second.recover.context.historical_tools = first.recover.context.historical_tools.clone();
    let expected = serde_json::to_vec(&second).unwrap();
    let next = journal
        .commit_with_mutations(Some(cursor.clone()), second, vec![])
        .await
        .unwrap();
    let node = Digest32::from_hex(&next.checkpoint_id).unwrap();
    let (_, frame) = journal.frame(node).await.unwrap();
    assert!(frame.catalogs.is_none());
    let initial = journal
        .frame(Digest32::from_hex(&cursor.checkpoint_id).unwrap())
        .await
        .unwrap()
        .1;
    assert_eq!(frame.metadata.refs, initial.metadata.refs);
    let other = ContentDomain::Session {
        owner: "owner".into(),
        session_id: "frame-b".into(),
    };
    let mut foreign = initial.metadata;
    assert!(foreign.decode(storage.as_ref(), &other).await.is_err());
    let cold = RuntimeJournalBackend::new(storage.clone(), "owner", "frame-a");
    let restored = cold.load_point(node).await.unwrap();
    assert_eq!(serde_json::to_vec(&restored.checkpoint).unwrap(), expected);
    let audit = AuditHandle::new(
        storage.clone(),
        AuditScope::new("owner", "frame-a", "frame-a"),
    );
    let mut ledger = Vec::new();
    let mut previous = None;
    for seq in 1..=3 {
        let mut raw =
            serde_json::to_vec(&json!({"id":seq,"envelope":{"payload":[{"text":body}]}})).unwrap();
        raw.push(b'\n');
        let hash = Digest32::of_bytes(&raw).to_hex();
        audit
            .append(seq - 1, previous.as_deref(), seq, &hash, &raw)
            .await
            .unwrap();
        audit
            .append(seq - 1, previous.as_deref(), seq, &hash, &raw)
            .await
            .unwrap();
        previous = Some(hash);
        ledger.extend_from_slice(&raw);
    }
    assert_eq!(audit.revision().await.unwrap(), Some(3));
    let events = storage
        .read_events(
            &StreamKey {
                owner: "owner".into(),
                session_id: "frame-a".into(),
                kind: StreamKind::Audit,
                ledger: String::new(),
            },
            0,
            3,
        )
        .await
        .unwrap();
    assert_eq!(events.len(), 3);
    for event in events {
        assert_eq!(event.event_kind, crate::ir::AUDIT_BODIES);
        let envelope = storage
            .get_bytes(&journal.domain(), event.body)
            .await
            .unwrap()
            .unwrap();
        assert!(envelope.len() < body.len());
    }
    let page = audit.read_events_page(0, 10).await.unwrap().unwrap();
    let actual: Vec<u8> = page.into_iter().flat_map(|(_, b)| b).collect();
    assert_eq!(actual, ledger);
    assert_eq!(
        storage
            .get_bytes(&journal.domain(), digest)
            .await
            .unwrap()
            .unwrap(),
        body.as_bytes()
    );
    post_compaction::verify(&storage).await;
}
