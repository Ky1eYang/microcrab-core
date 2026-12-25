use super::*;
use crate::{Limits, State};
use microcrab_auditor::VariableView;
use microcrab_generate_transport::{CarrierEnvelopeVersion, ImportantInput, StateFrame};
use microcrab_protocol::{AssistantProviderMetadata, InputPart, Response, ToolCall, Usage};
use serde_json::json;
use std::sync::atomic::AtomicBool;
use tokio_util::sync::CancellationToken;

fn scope_for(id: &RoundSnapshotIdentity, rev: u64) -> RoundScope {
    RoundScope {
        session_id: id.session_id.clone(),
        epoch_id: id.epoch_id,
        turn_id: id.turn_id,
        round_id: id.round_id,
        edge: id.edge,
        revision: rev,
    }
}

fn sample_content() -> Content {
    Content {
        epoch: 7,
        subagent: None,
        system: "PROTECTED_SYSTEM".into(),
        items: vec![
            ContentItem::State(StateFrame::StateSnapshot {
                state: json!({"secret_flag": true}),
            }),
            ContentItem::User {
                parts: vec![
                    InputPart::Text {
                        text: "hello SECRET_1234 and αβγ!".into(),
                    },
                    InputPart::Image {
                        source: microcrab_protocol::ImageSource::Data {
                            media_type: "image/png".into(),
                            data: vec![1, 2, 3],
                        },
                    },
                ],
                source: None,
                envelope: Some(CarrierEnvelopeVersion::Important {
                    notice: ImportantInput::new("protected notice").unwrap(),
                }),
            },
            ContentItem::Assistant {
                content: "assistant draft".into(),
                tool_calls: vec![ToolCall {
                    id: "call_1".into(),
                    name: "run".into(),
                    arguments: json!({"cmd": "echo hi"}),
                    provider_metadata: None,
                }],
                provider_metadata: None,
            },
            ContentItem::Tool {
                call_id: "call_1".into(),
                content: "tool body".into(),
                parts: vec![InputPart::Text {
                    text: "tool part text".into(),
                }],
            },
        ],
        tools: vec![],
        max_output_tokens: 512,
        max_bytes: 64 * 1024,
        turn_id: Some(2),
        round: Some(1),
    }
}

#[test]
fn chunked_streaming_scan_matches_whole_input_across_every_split() {
    let fixture = "αβ SECRET_1234 mid foo foobar γ SECRET_5678 end";
    let limits = RoundSnapshotLimits::for_context_budget(64 * 1024);

    for pat_str in [r"SECRET_[0-9]{4}", r"foo|foobar", r"\b[a-z]{3}\b"] {
        let pattern = StreamingPattern::compile(pat_str, &limits).unwrap();
        let mut whole = StreamingFieldScanner::new();
        whole.scan_available(&pattern, fixture, true);
        let expected = whole.matches().to_vec();
        assert!(!expected.is_empty(), "fixture should match {pat_str}");

        // Exercise every single 1-char split (stepping by UTF-8 boundaries).
        let char_bounds: Vec<usize> = fixture
            .char_indices()
            .map(|(i, _)| i)
            .chain(std::iter::once(fixture.len()))
            .collect();
        let mut per_char = StreamingFieldScanner::new();
        let mut buf = String::new();
        for win in char_bounds.windows(2) {
            buf.push_str(&fixture[win[0]..win[1]]);
            per_char.scan_available(&pattern, &buf, false);
            // Protected tail never releases unread lookahead bytes prematurely.
            assert!(per_char.releasable_prefix() <= buf.len());
        }
        per_char.scan_available(&pattern, &buf, true);
        assert_eq!(
            per_char.matches(),
            expected.as_slice(),
            "1-char split parity for {pat_str}"
        );
        assert_eq!(per_char.releasable_prefix(), fixture.len());

        // Exercise every 2-chunk and 3-chunk split over the full fixture.
        for &b1 in &char_bounds {
            let mut two = StreamingFieldScanner::new();
            let mut b = String::new();
            b.push_str(&fixture[..b1]);
            two.scan_available(&pattern, &b, false);
            b.push_str(&fixture[b1..]);
            two.scan_available(&pattern, &b, true);
            assert_eq!(
                two.matches(),
                expected.as_slice(),
                "2-chunk split at {b1} for {pat_str}"
            );

            for &b2 in &char_bounds {
                if b2 < b1 {
                    continue;
                }
                let mut three = StreamingFieldScanner::new();
                let mut c = String::new();
                c.push_str(&fixture[..b1]);
                three.scan_available(&pattern, &c, false);
                c.push_str(&fixture[b1..b2]);
                three.scan_available(&pattern, &c, false);
                c.push_str(&fixture[b2..]);
                three.scan_available(&pattern, &c, true);
                assert_eq!(
                    three.matches(),
                    expected.as_slice(),
                    "3-chunk split ({b1}, {b2}) for {pat_str}"
                );
            }
        }
    }
}

#[test]
fn streaming_rejects_unbounded_patterns_and_invalidates_after_patch() {
    let mut limits = RoundSnapshotLimits::for_context_budget(64 * 1024);
    limits.max_streaming_tail_bytes = 32;

    for bad in [r".*", r".+", r"a{1,}", r"[a-z]{40}"] {
        assert!(
            StreamingPattern::compile(bad, &limits).is_err(),
            "{bad} must fail"
        );
    }

    let id = RoundSnapshotIdentity {
        session_id: "s1".into(),
        epoch_id: 1,
        turn_id: 1,
        round_id: 1,
        edge: RoundEdge::BeforeRound,
    };
    let mut content = sample_content();
    content.items = vec![ContentItem::User {
        parts: vec![InputPart::Text {
            text: "prefix SECRET_".into(),
        }],
        source: None,
        envelope: None,
    }];
    let handle = RoundSnapshotHandle::from_content(id.clone(), &content, limits).unwrap();
    handle
        .register_streaming_check("redact", r"SECRET_[0-9]{4}")
        .unwrap();
    let rev2 = handle
        .append_chunk(&scope_for(&id, 1), "items[0].parts[0].text", "9999 tail")
        .unwrap();
    // Before finish_streaming_checks, the active tail containing SECRET_9999 or unverified bytes stays protected.
    let prefix_before_finish = handle.releasable_prefix("items[0].parts[0].text").unwrap();
    assert!(prefix_before_finish < "prefix SECRET_9999 tail".len());

    // Patch out SECRET_9999 -> SAFE_ITEM, check invalidation updates matches cleanly.
    let start = "prefix ".len();
    let end = "prefix SECRET_9999".len();
    let patched = handle
        .patch(
            &scope_for(&id, rev2),
            vec![RoundPatch {
                field: "items[0].parts[0].text".into(),
                start,
                end,
                replacement: "SAFE_ITEM".into(),
            }],
        )
        .unwrap();
    assert_eq!(patched.revision, rev2 + 1);
    handle.finish_streaming_checks().unwrap();
    assert!(
        handle
            .streaming_matches("redact", "items[0].parts[0].text")
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        handle.releasable_prefix("items[0].parts[0].text").unwrap(),
        "prefix SAFE_ITEM tail".len()
    );

    // Regression: when an edit occurs shortly after a match (`m.start < rewind < m.end`),
    // invalidation must rewind scan_cursor back to `m.start` so the match is preserved.
    let edge_text = "0123SECRET_1234______";
    let edge_content = Content {
        epoch: 1,
        subagent: None,
        system: "sys".into(),
        items: vec![ContentItem::User {
            parts: vec![InputPart::Text {
                text: edge_text.into(),
            }],
            source: None,
            envelope: None,
        }],
        tools: vec![],
        max_output_tokens: 512,
        max_bytes: 0,
        turn_id: Some(1),
        round: Some(1),
    };
    let edge_handle = RoundSnapshotHandle::from_content(
        id.clone(),
        &edge_content,
        RoundSnapshotLimits::for_context_budget(64 * 1024),
    )
    .unwrap();
    edge_handle
        .register_streaming_check("redact", r"SECRET_[0-9]{4}")
        .unwrap();
    let edit_outcome = edge_handle
        .patch(
            &scope_for(&id, 1),
            vec![RoundPatch {
                field: "items[0].parts[0].text".into(),
                start: 20,
                end: 21,
                replacement: "!".into(),
            }],
        )
        .unwrap();
    assert_eq!(edit_outcome.revision, 2);
    edge_handle.finish_streaming_checks().unwrap();
    let kept = edge_handle
        .streaming_matches("redact", "items[0].parts[0].text")
        .unwrap();
    assert_eq!(
        kept,
        vec![crate::runtime::round_snapshot::StreamingMatch { start: 4, end: 15 }]
    );
}

#[test]
fn snapshot_rejects_bad_scopes_overlaps_utf8_splits_and_protects_immutable_fields() {
    let id = RoundSnapshotIdentity {
        session_id: "s1".into(),
        epoch_id: 7,
        turn_id: 2,
        round_id: 1,
        edge: RoundEdge::BeforeRound,
    };
    let base = sample_content();
    let limits = RoundSnapshotLimits::for_context_budget(64 * 1024);
    let handle = RoundSnapshotHandle::from_content(id.clone(), &base, limits).unwrap();

    let fields = handle.fields(&scope_for(&id, 1)).unwrap();
    let names: Vec<&str> = fields.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "items[1].parts[0].text",
            "items[2].content",
            "items[3].content",
            "items[3].parts[0].text"
        ]
    );
    // Protected fields must never be exposed.
    for forbidden in ["system", "tools", "items[0]", "items[2].tool_calls[0].id"] {
        assert!(!names.iter().any(|n| n.contains(forbidden)));
    }

    // Wrong session, epoch, turn, round, edge, revision must fail cleanly.
    let mut wrong_session = scope_for(&id, 1);
    wrong_session.session_id = "other".into();
    assert!(handle.fields(&wrong_session).is_err());

    let mut wrong_turn = scope_for(&id, 1);
    wrong_turn.turn_id = 99;
    assert!(handle.fields(&wrong_turn).is_err());

    let mut wrong_edge = scope_for(&id, 1);
    wrong_edge.edge = RoundEdge::AfterRound;
    assert!(handle.fields(&wrong_edge).is_err());

    assert!(handle.fields(&scope_for(&id, 2)).is_err());

    // Split multi-byte UTF-8 ('α' at byte offset of 'α' + 1) fails without mutation.
    let alpha_offset = "hello SECRET_1234 and ".len();
    assert!(
        handle
            .patch(
                &scope_for(&id, 1),
                vec![RoundPatch {
                    field: "items[1].parts[0].text".into(),
                    start: alpha_offset + 1,
                    end: alpha_offset + 2,
                    replacement: "X".into(),
                }]
            )
            .is_err()
    );
    assert_eq!(handle.metrics().revision, 1);

    // Overlapping spans & duplicate zero-length insertions fail without partial mutation.
    assert!(
        handle
            .patch(
                &scope_for(&id, 1),
                vec![
                    RoundPatch {
                        field: "items[2].content".into(),
                        start: 0,
                        end: 5,
                        replacement: "A".into(),
                    },
                    RoundPatch {
                        field: "items[1].parts[0].text".into(),
                        start: 0,
                        end: 5,
                        replacement: "B".into(),
                    },
                    RoundPatch {
                        field: "items[1].parts[0].text".into(),
                        start: 3,
                        end: 8,
                        replacement: "C".into(),
                    },
                ]
            )
            .is_err()
    );
    assert!(
        handle
            .patch(
                &scope_for(&id, 1),
                vec![
                    RoundPatch {
                        field: "items[2].content".into(),
                        start: 2,
                        end: 2,
                        replacement: "x".into(),
                    },
                    RoundPatch {
                        field: "items[2].content".into(),
                        start: 2,
                        end: 2,
                        replacement: "y".into(),
                    },
                ]
            )
            .is_err()
    );
    assert_eq!(handle.metrics().revision, 1);

    // Valid atomic multi-field grep + patch works and records 0 copied bytes!
    let matches = handle
        .grep(&scope_for(&id, 1), None, r"SECRET_[0-9]{4}", None)
        .unwrap();
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].field, "items[1].parts[0].text");
    assert_eq!(matches[0].start, 6);
    assert_eq!(matches[0].len, 11);

    let outcome = handle
        .patch(
            &scope_for(&id, 1),
            vec![
                RoundPatch {
                    field: matches[0].field.clone(),
                    start: matches[0].start,
                    end: matches[0].start + matches[0].len,
                    replacement: "[MASKED]".into(),
                },
                RoundPatch {
                    field: "items[2].content".into(),
                    start: 0,
                    end: 9,
                    replacement: "edited".into(),
                },
            ],
        )
        .unwrap();
    assert_eq!(outcome.revision, 2);
    assert_eq!(outcome.applied, 2);
    assert_eq!(handle.metrics().copied_bytes, 0);

    // Stale revision 1 is rejected after patch advanced to 2.
    assert!(handle.fields(&scope_for(&id, 1)).is_err());

    let committed = handle.apply_to_content(&base).unwrap();
    assert_eq!(committed.system, base.system);
    assert_eq!(committed.epoch, base.epoch);
    assert_eq!(committed.items[0], base.items[0]);
    if let ContentItem::User {
        parts,
        source,
        envelope,
    } = &committed.items[1]
    {
        assert_eq!(source, &None);
        assert!(envelope.is_some());
        assert_eq!(
            parts[0],
            InputPart::Text {
                text: "hello [MASKED] and αβγ!".into()
            }
        );
        assert_eq!(
            parts[1],
            InputPart::Image {
                source: microcrab_protocol::ImageSource::Data {
                    media_type: "image/png".into(),
                    data: vec![1, 2, 3],
                },
            }
        );
    } else {
        panic!("expected user item");
    }

    // Revoking clears all state and rejects subsequent calls.
    handle.revoke_and_clear();
    assert!(handle.fields(&scope_for(&id, 2)).is_err());
    assert!(handle.apply_to_content(&base).is_err());
}

#[test]
fn snapshot_limits_and_after_round_rfc6901_tool_args_enforced() {
    let mut limits = RoundSnapshotLimits::for_context_budget(200);
    limits.max_matches_per_grep = 2;
    limits.max_text_copy_bytes = 5;
    limits.max_total_copied_bytes = 8;
    limits.max_patches_per_batch = 2;
    limits.max_total_patches = 3;
    limits.max_output_growth_bytes = 20;

    let id = RoundSnapshotIdentity {
        session_id: "s1".into(),
        epoch_id: 1,
        turn_id: 1,
        round_id: 1,
        edge: RoundEdge::AfterRound,
    };
    let response = Response {
        content: "aa aa aa".into(),
        tool_calls: vec![ToolCall {
            id: "immutable_id".into(),
            name: "shell".into(),
            arguments: json!({"a/b~c": "old cmd", "count": 42}),
            provider_metadata: None,
        }],
        usage: Usage::default(),
        provider_metadata: Some(AssistantProviderMetadata::Neutral {
            parts: vec![],
            replay_hints: vec![],
        }),
    };

    let handle = RoundSnapshotHandle::from_response(id.clone(), &response, limits).unwrap();
    // Over grep match limit fails without truncation.
    assert!(matches!(
        handle.grep(&scope_for(&id, 1), Some("response.content"), "aa", None),
        Err(SnapshotOpError::Limit(_))
    ));
    // Over text copy limits fails.
    assert!(matches!(
        handle.text(&scope_for(&id, 1), "response.content", 0, 6),
        Err(SnapshotOpError::Limit(_))
    ));
    assert_eq!(
        handle
            .text(&scope_for(&id, 1), "response.content", 0, 5)
            .unwrap(),
        "aa aa"
    );
    assert!(matches!(
        handle.text(&scope_for(&id, 1), "response.content", 0, 4),
        Err(SnapshotOpError::Limit(_))
    ));
    // Over growth limit fails atomically.
    assert!(matches!(
        handle.patch(
            &scope_for(&id, 1),
            vec![RoundPatch {
                field: "response.content".into(),
                start: 0,
                end: 0,
                replacement: "x".repeat(25),
            }]
        ),
        Err(SnapshotOpError::Limit(_))
    ));

    // Patching RFC 6901 escaped key in tool arguments preserves non-string fields and id/name.
    let out = handle
        .patch(
            &scope_for(&id, 1),
            vec![RoundPatch {
                field: "tool_calls[0].arguments/a~1b~0c".into(),
                start: 0,
                end: 3,
                replacement: "new".into(),
            }],
        )
        .unwrap();
    assert_eq!(out.revision, 2);
    let updated = handle.apply_to_response(&response).unwrap();
    assert_eq!(updated.tool_calls[0].id, "immutable_id");
    assert_eq!(updated.tool_calls[0].name, "shell");
    assert_eq!(updated.tool_calls[0].arguments["a/b~c"], json!("new cmd"));
    assert_eq!(updated.tool_calls[0].arguments["count"], json!(42));
}

#[tokio::test]
async fn staged_round_vars_rollback_on_drop_and_commit_atomically() {
    let closed = Arc::new(AtomicBool::new(false));
    let faulted = Arc::new(AtomicBool::new(false));
    let (state, _endpoint) = State::new(Limits::default()).bind_writer(closed, faulted);
    state.inject("client_var", json!("keep")).await.unwrap();

    // Staging validates owner permissions eagerly without mutating live State.
    let mut staged = StagedRoundVars::new(&state);
    assert!(
        staged
            .stage_change(crate::VariablesChange {
                set: serde_json::Map::from_iter([("client_var".into(), json!("hijack"))]),
                ..Default::default()
            })
            .is_err()
    );
    assert!(
        staged
            .stage_change(crate::VariablesChange {
                set: serde_json::Map::from_iter([("time".into(), json!("bad"))]),
                ..Default::default()
            })
            .is_err()
    );
    staged
        .stage_change(crate::VariablesChange {
            set: serde_json::Map::from_iter([("round_flag".into(), json!("staged"))]),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(staged.get("round_flag").unwrap(), Some(json!("staged")));
    let view = StagedVariableView::new(&state, None);
    assert_eq!(view.get("client_var"), Some(json!("keep")));
    let staged_arc = Arc::new(std::sync::Mutex::new(staged));
    {
        let view = StagedVariableView::new(&state, Some(&staged_arc));
        assert_eq!(view.get("round_flag"), Some(json!("staged")));
        assert_eq!(view.get("client_var"), Some(json!("keep")));
    }
    assert!(state.extract("round_flag").is_none());

    // Dropping without commit leaves zero changes in live State.
    drop(staged_arc);
    assert!(state.extract("round_flag").is_none());

    // Committing staged changes publishes atomically.
    let mut staged2 = StagedRoundVars::new(&state);
    staged2
        .stage_change(crate::VariablesChange {
            set: serde_json::Map::from_iter([("round_flag".into(), json!("committed"))]),
            ..Default::default()
        })
        .unwrap();
    let binding = crate::state::wasm::SessionBinding::from_state(state.clone());
    binding
        .change_batch(staged2.into_changes(), CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(state.extract("round_flag"), Some(json!("committed")));
}
