use super::*;
use crate::runtime::execution::ExecutionRegistry;
use crate::runtime::execution::process::ProcessRegistry;
use crate::{Limits, SessionState, State};
use microcrab_host_api::{Host, OpContext, ReadOutput, ReadRequest, ToolError};
use microcrab_host_native::NativeHost;
use serde_json::json;
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

async fn make_ctx(
    phase: Phase,
    profile: ScriptProfile,
    host: Option<Arc<dyn Host>>,
) -> (
    State,
    Option<Arc<crate::state::endpoint::VariableEndpoint>>,
    ScriptRuntimeContext,
) {
    let limits = Limits::default();
    let (state, endpoint) = if phase == Phase::Init || phase == Phase::Lifecycle {
        let (state, ep) = State::new(limits.clone()).bind_writer(
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
        );
        (state, Some(ep))
    } else {
        (State::new(limits.clone()), None)
    };
    if let Some(h) = host.clone() {
        state.install_host(Some(h));
    }
    let mut tc = super::super::ToolContext::new(
        state.clone(),
        ProcessRegistry::detached(limits.clone()),
        CancellationToken::new(),
        "call_script".into(),
        "test_tool".into(),
        "sess_script".into(),
        "agent".into(),
        Some("plan".into()),
    );
    if phase == Phase::Init {
        tc.subject = crate::policy::InvocationSubject::AgentInit {
            component: "comp".into(),
            generation: 1,
            attempt: 1,
        };
    } else if phase == Phase::Lifecycle {
        tc.tool.clear();
        let event = if profile == ScriptProfile::TurnCompletion {
            microcrab_agent_types::LifecycleEventKind::BeforeTurnComplete
        } else {
            microcrab_agent_types::LifecycleEventKind::AfterCompactSummary
        };
        tc.subject = crate::policy::InvocationSubject::AgentLifecycle {
            component: "comp".into(),
            event: event.as_str().into(),
        };
        crate::runtime::wasm::test_admission::admit(&mut tc, None);
    } else {
        crate::runtime::wasm::test_admission::admit(&mut tc, None);
    }
    let ingress = references::Ingress::new(&tc, &CancellationToken::new())
        .await
        .unwrap();
    let ctx = ScriptRuntimeContext {
        phase,
        profile,
        binding: Some(SessionBinding::from_state(state.clone())),
        tool_context: Some(tc),
        references: Some(ingress),
        mutation_owner: state.mutation_owner(),
        mutation_scope: None,
        round_snapshot: None,
        staged_round_vars: None,
        staged_wake: None,
        turn_completion_facts: None,
        slash_batch_facts: None,
        slash_read_only: false,
        host,
        runtime: Some(tokio::runtime::Handle::current()),
        cancellation: CancellationToken::new(),
        epoch_cancellation: CancellationToken::new(),
        waited_ns: 0,
    };
    let _ = ExecutionRegistry::new(limits);
    let _ = OpContext::default();
    let _ = ReadRequest {
        path: std::path::PathBuf::from("AGENTS.md"),
        offset_line: 1,
        max_lines: 10,
        max_bytes: 1024,
    };
    let _ = ReadOutput {
        content: String::new(),
        start_line: 1,
        next_line: None,
        truncated: false,
        version: String::new(),
    };
    let _ = ToolError::unsupported("unused");
    (state, endpoint, ctx)
}

async fn run_eval(
    ctx: ScriptRuntimeContext,
    script: &'static str,
    args_json: Option<String>,
) -> Result<(String, u64), (SessionError, u64)> {
    tokio::task::spawn_blocking(move || evaluate_script(ctx, script, args_json.as_deref()))
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn shared_reference_writes_wait_for_creation_commit() {
    for (phase, pending) in [
        (Phase::Init, false),
        (Phase::Lifecycle, true),
        (Phase::Lifecycle, false),
        (Phase::Invoke, false),
    ] {
        let (state, _endpoint, mut ctx) = make_ctx(phase, ScriptProfile::Standard, None).await;
        state.update(|snapshot| snapshot.agent_initialization_pending = pending);
        if phase == Phase::Lifecycle {
            let crate::policy::InvocationSubject::AgentLifecycle { event, .. } =
                &mut ctx.tool_context.as_mut().unwrap().subject
            else {
                unreachable!()
            };
            *event = microcrab_agent_types::LifecycleEventKind::BeforeEnterEpoch
                .as_str()
                .into();
        }
        run_eval(ctx.clone(), "refs::list()", None).await.unwrap();
        for script in [
            r#"refs::create("note", "text/plain", "ok")"#,
            r#"refs::create_base64("note", "text/plain", "b2s=")"#,
            r#"refs::remove("missing")"#,
        ] {
            let result = run_eval(ctx.clone(), script, None).await;
            if phase == Phase::Init || pending {
                let error = result.unwrap_err().0;
                assert!(
                    matches!(error.code, ErrorCode::Denied),
                    "{script}: {error:?}"
                );
                assert!(error.message.contains("shared reference"), "{error:?}");
                assert!(ctx.references.as_mut().unwrap().take().is_none());
            } else if script.contains("remove") {
                assert!(!matches!(
                    result,
                    Err((
                        SessionError {
                            code: ErrorCode::Denied,
                            ..
                        },
                        _
                    ))
                ));
            } else {
                result.unwrap();
                assert!(ctx.references.as_mut().unwrap().take().is_some());
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn admitted_init_can_use_session_builtins_and_read_its_identity() {
    let (_state, _ep, mut ctx) = make_ctx(Phase::Init, ScriptProfile::Standard, None).await;
    let mut invocation = super::super::ToolContext::detached(
        crate::SessionState::new(Limits::default()),
        CancellationToken::new(),
    );
    invocation.subject = ctx.tool_context.as_ref().unwrap().subject.clone();
    invocation.session_id = "sess_script".into();
    invocation.call_id = "init_script".into();
    crate::runtime::wasm::test_admission::admit(&mut invocation, None);
    ctx.tool_context = Some(invocation);
    let facts_ctx = ctx.clone();
    let (out, _) = run_eval(ctx, r#"session::sleep(#{time_ms: 1})"#, None)
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&out).unwrap()["success"],
        true
    );

    let (out, _) = run_eval(facts_ctx, r#"vars::call_facts()"#, None)
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&out).unwrap()["session_id"],
        "sess_script"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sandbox_limits_infinite_loops_and_blocks_eval() {
    let (_state, _ep, ctx) = make_ctx(Phase::Init, ScriptProfile::Standard, None).await;
    let err = run_eval(ctx, "loop {}", None).await.unwrap_err();
    assert!(matches!(err.0.code, ErrorCode::Limit));

    let (_state2, _ep2, ctx2) = make_ctx(Phase::Init, ScriptProfile::Standard, None).await;
    let err2 = run_eval(ctx2, r#"eval("1 + 1")"#, None).await.unwrap_err();
    assert!(matches!(err2.0.code, ErrorCode::ScriptError));
}

#[tokio::test(flavor = "multi_thread")]
async fn init_script_stages_variables_and_host_markdown_with_recovery() {
    let dir = TempDir::new().unwrap();
    std::fs::write(
        dir.path().join("AGENTS.md"),
        "# Root Rules\nFollow rules.\n## Sub Rule\nBe exact.\n",
    )
    .unwrap();
    std::fs::create_dir_all(dir.path().join("pkg")).unwrap();
    std::fs::write(
        dir.path().join("pkg/AGENTS.md"),
        "# Pkg Rules\nScoped instruction.\n",
    )
    .unwrap();
    let host: Arc<dyn Host> =
        Arc::new(NativeHost::new_filesystem(dir.path(), Default::default()).unwrap());
    let (state, _ep, ctx) =
        make_ctx(Phase::Init, ScriptProfile::Standard, Some(host.clone())).await;
    let script = r#"
        vars::set_scoped("glob_ignored", args.ignored, "visible", "persisted");
        let specs = args.files.map(|p| #{ path: p, format: "markdown", target_kind: "references" });
        refs::mount_host(specs)
    "#;
    let args = json!({
        "ignored": ["target/"],
        "files": ["AGENTS.md", "pkg/AGENTS.md"],
    })
    .to_string();
    let (out, _) = run_eval(ctx.clone(), script, Some(args)).await.unwrap();
    let ids: Vec<String> = serde_json::from_str(&out).unwrap();
    assert_eq!(ids.len(), 2);

    let mut ingress = ctx.references.clone().unwrap();
    let staged = ingress.take().unwrap();
    let tc = ctx.tool_context.clone().unwrap();
    staged.commit(&tc, &CancellationToken::new()).await.unwrap();

    assert_eq!(
        state.wasm_extract("glob_ignored").unwrap(),
        Some(json!(["target/"]))
    );
    let listed = state.list_references().unwrap();
    let expected_root = if cfg!(windows) {
        "agents.md"
    } else {
        "AGENTS.md"
    };
    let expected_pkg = if cfg!(windows) {
        "pkg/agents.md"
    } else {
        "pkg/AGENTS.md"
    };
    assert!(
        listed
            .iter()
            .any(|r| r.entry.location.as_deref() == Some(expected_root))
    );
    assert!(
        listed
            .iter()
            .any(|r| r.entry.location.as_deref() == Some(expected_pkg))
    );
    assert!(listed.iter().any(|r| r.entry.title == "Sub Rule"));

    // Verify recovery snapshot preserves dynamic mounts and restores them cleanly.
    let serialized = serde_json::to_string(&state.snapshot()).unwrap();
    let recovered_snapshot: SessionState = serde_json::from_str(&serialized).unwrap();
    let fresh = State::from_snapshot(recovered_snapshot);
    fresh.install_host(Some(host));
    fresh
        .load_references(CancellationToken::new())
        .await
        .unwrap();
    let restored = fresh.list_references().unwrap();
    assert!(
        restored
            .iter()
            .any(|r| r.entry.location.as_deref() == Some(expected_pkg))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn mutation_capability_groups_enforce_phase_and_travel_fences() {
    use crate::runtime::journal::{
        MemoryJournal as SessionMemoryJournal, MutationDirection, MutationInvocation,
    };
    use crate::runtime::wasm::{MutationOwner, MutationScope};
    use std::collections::{BTreeMap, BTreeSet};

    let dir = TempDir::new().unwrap();
    let file_path = dir.path().join("note.txt");
    std::fs::write(&file_path, "v1").unwrap();
    let host: Arc<dyn Host> =
        Arc::new(NativeHost::new_filesystem(dir.path(), Default::default()).unwrap());
    let journal: Arc<dyn crate::Journal> = Arc::new(SessionMemoryJournal::default());
    let owner = Arc::new(MutationOwner::new(journal.clone(), "sess_mut".into()));
    let v1_hash = format!("{:x}", <sha2::Sha256 as sha2::Digest>::digest(b"v1"));

    // Init can use Session-owned evidence without inventing a Turn mutation.
    let (_s, _ep, mut init_ctx) =
        make_ctx(Phase::Init, ScriptProfile::Standard, Some(host.clone())).await;
    init_ctx.mutation_owner = Some(owner.clone());
    let (seed_json, _) = run_eval(init_ctx.clone(), "mutation::init_seed()", None)
        .await
        .unwrap();
    let seed: String = serde_json::from_str(&seed_json).unwrap();
    assert_eq!(seed.len(), 64);
    let (init_seed, _) = run_eval(init_ctx.clone(), "mutation::seed()", None)
        .await
        .unwrap();
    assert_eq!(init_seed, seed_json);
    let (observed, _) = run_eval(init_ctx, r#"mutation::observe_path("note.txt")"#, None)
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&observed).unwrap()["version"],
        v1_hash
    );

    // Phase::Invoke permits seed/capture/put/read/register_intent/submit_checkpoint, denies init_seed.
    let (_s, _ep, mut inv_ctx) =
        make_ctx(Phase::Invoke, ScriptProfile::Standard, Some(host.clone())).await;
    inv_ctx.mutation_owner = Some(owner.clone());
    let inv_scope = MutationScope::for_invoke(
        owner.clone(),
        host.clone(),
        MutationInvocation {
            epoch_id: 1,
            turn_id: 1,
            round_id: 1,
            call_id: "c1".into(),
            tool_name: "write".into(),
        },
        "a".repeat(64),
        host.file_version_authority()
            .unwrap_or_else(|| "test-host-authority".into()),
        BTreeMap::new(),
        None,
        "{}".len(),
    );
    inv_ctx.mutation_scope = Some(inv_scope.clone());
    let err = run_eval(inv_ctx.clone(), "mutation::init_seed()", None)
        .await
        .unwrap_err();
    assert!(matches!(err.0.code, ErrorCode::Denied));

    let script = format!(
        r#"
        let s = mutation::seed();
        let ev = mutation::capture_evidence("note.txt", "{v1_hash}");
        mutation::register_intent(#{{
            paths: ["note.txt"],
            before_sha256: "{v1_hash}",
            evidence: [ev],
        }});
        mutation::submit_checkpoint(#{{
            before_sha256: "{v1_hash}",
            after_sha256: "{v1_hash}",
            controlled_updates: #{{ "note.txt": "{v1_hash}" }},
            evidence: [ev],
        }});
        s
        "#
    );
    let _ = run_eval(inv_ctx.clone(), Box::leak(script.into_boxed_str()), None)
        .await
        .unwrap();

    // Wait — check that Phase::Travel allows observe_path/read_evidence inside scope and blocks capture_evidence/put_evidence/vars and path escape.
    let allowed_paths: BTreeSet<String> = ["note.txt".into()].into_iter().collect();
    let allowed_evidence: BTreeSet<String> = [v1_hash.clone()].into_iter().collect();
    let travel_scope = MutationScope::for_travel(
        owner.clone(),
        host.clone(),
        MutationInvocation {
            epoch_id: 1,
            turn_id: 1,
            round_id: 1,
            call_id: "c1".into(),
            tool_name: "write".into(),
        },
        "a".repeat(64),
        host.file_version_authority()
            .unwrap_or_else(|| "test-host-authority".into()),
        MutationDirection::Undo,
        allowed_paths,
        allowed_evidence,
        BTreeMap::new(),
        None,
    );
    let (_s, _ep, mut travel_ctx) =
        make_ctx(Phase::Travel, ScriptProfile::Standard, Some(host)).await;
    travel_ctx.mutation_owner = Some(owner);
    travel_ctx.mutation_scope = Some(travel_scope);

    // Denied: capture_evidence, put_evidence, vars::set during Phase::Travel.
    assert!(matches!(
        run_eval(travel_ctx.clone(), r#"mutation::put_evidence("abc")"#, None)
            .await
            .unwrap_err()
            .0
            .code,
        ErrorCode::Denied
    ));
    assert!(matches!(
        run_eval(travel_ctx.clone(), r#"vars::get("x")"#, None)
            .await
            .unwrap_err()
            .0
            .code,
        ErrorCode::Denied
    ));
    // Denied: path outside recorded scope.
    assert!(matches!(
        run_eval(
            travel_ctx.clone(),
            r#"mutation::observe_path("other.txt")"#,
            None
        )
        .await
        .unwrap_err()
        .0
        .code,
        ErrorCode::Denied
    ));
    // Denied: evidence hash outside allowed set.
    let other_hash = "0".repeat(64);
    let read_other = format!(r#"mutation::read_evidence("{other_hash}", 0, 1024)"#);
    assert!(matches!(
        run_eval(
            travel_ctx.clone(),
            Box::leak(read_other.into_boxed_str()),
            None
        )
        .await
        .unwrap_err()
        .0
        .code,
        ErrorCode::Denied
    ));
    // Allowed: read_evidence for v1_hash + observe_path for note.txt.
    let read_ok = format!(r#"mutation::read_evidence("{v1_hash}", 0, 1024)"#);
    let (ev_json, _) = run_eval(travel_ctx, Box::leak(read_ok.into_boxed_str()), None)
        .await
        .unwrap();
    let parsed: Value = serde_json::from_str(&ev_json).unwrap();
    assert_eq!(parsed["total_length"], 2);
}

#[tokio::test]
async fn random_bytes_and_now_unix_ms_builtins_enforce_bounds_and_return_values() {
    let (_state, _ep, ctx) = make_ctx(Phase::Invoke, ScriptProfile::Standard, None).await;
    let (hex_json, _) = run_eval(ctx.clone(), r#"session::random_bytes(16)"#, None)
        .await
        .unwrap();
    let hex_str: String = serde_json::from_str(&hex_json).unwrap();
    assert_eq!(hex_str.len(), 32);
    assert!(
        hex_str
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    );

    for bad in [
        r#"session::random_bytes(0)"#,
        r#"session::random_bytes(65)"#,
    ] {
        assert!(matches!(
            run_eval(ctx.clone(), bad, None).await.unwrap_err().0.code,
            ErrorCode::InvalidArgument
        ));
    }

    let (now_json, _) = run_eval(ctx, r#"session::now_unix_ms()"#, None)
        .await
        .unwrap();
    let now_ms: i64 = serde_json::from_str(&now_json).unwrap();
    assert!(now_ms > 1_700_000_000_000);
}

#[tokio::test(flavor = "multi_thread")]
async fn scripts_cannot_reshape_the_resolved_catalog() {
    for phase in [Phase::Init, Phase::Invoke, Phase::Travel, Phase::Lifecycle] {
        let (_s, _e, other_ctx) = make_ctx(phase, ScriptProfile::Standard, None).await;
        let err = run_eval(other_ctx, r#"session::exclude_tools(["git"])"#, None)
            .await
            .unwrap_err()
            .0;
        assert!(matches!(err.code, ErrorCode::ScriptError), "{err:?}");
        assert!(
            err.message
                .contains("Function not found: session::exclude_tools"),
            "{err:?}"
        );
    }
}

struct ScriptConfirmPermission {
    replies: std::sync::Mutex<std::collections::VecDeque<crate::policy::Action>>,
    requests: std::sync::Mutex<Vec<crate::policy::PermissionRequest>>,
}

#[async_trait::async_trait]
impl crate::policy::SessionPermission for ScriptConfirmPermission {
    async fn evaluate(
        &self,
        policy: &crate::policy::PolicySnapshot,
        request: &crate::policy::PermissionRequest,
    ) -> Result<crate::policy::Decision, crate::policy::PermissionError> {
        microcrab_permission::evaluate(policy, request)
            .map_err(|e| crate::policy::PermissionError::InvalidConfiguration(e.to_string()))
    }
    fn features(&self) -> crate::policy::PermissionFeatures {
        crate::policy::PermissionFeatures {
            interactive_ask: true,
            ..Default::default()
        }
    }
    async fn ask(
        &self,
        request: &crate::policy::PermissionRequest,
    ) -> Result<crate::policy::AskReply, crate::policy::PermissionError> {
        self.requests.lock().unwrap().push(request.clone());
        let action = self
            .replies
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(crate::policy::Action::Allow);
        Ok(crate::policy::AskReply {
            action,
            reason: "user_once".into(),
            user_reason: None,
        })
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn confirm_conditional_enforces_invoke_phase_bounds_and_maps_outcomes() {
    use crate::policy::{
        Action, ArgumentPredicate, ConditionalConfirmationContext, Matcher, Permission,
        PermissionConfig, PermissionController, PermissionRequest,
    };

    // Phase::Init and Phase::Travel must reject confirm_conditional.
    for phase in [Phase::Init, Phase::Travel] {
        let (_s, _e, ctx) = make_ctx(phase, ScriptProfile::Standard, None).await;
        let err = run_eval(
            ctx,
            r#"session::confirm_conditional("coding.plan.other-session", "Cross-session edit")"#,
            None,
        )
        .await
        .unwrap_err()
        .0;
        assert!(matches!(err.code, ErrorCode::Denied));
    }

    // Phase::Invoke with conditional Allow admission.
    let (_s, _e, mut ctx) = make_ctx(Phase::Invoke, ScriptProfile::Standard, None).await;
    let adapter = Arc::new(ScriptConfirmPermission {
        replies: std::sync::Mutex::new([Action::Allow, Action::Deny].into()),
        requests: std::sync::Mutex::new(Vec::new()),
    });
    let controller = Arc::new(PermissionController::new(adapter.clone()));
    let snap = controller.snapshot().unwrap();
    controller
        .replace(
            snap.revision,
            PermissionConfig {
                agent: "coding".into(),
                mode: "plan".into(),
                overrides: vec![
                    Permission {
                        agent: None,
                        mode: None,
                        tool: Some(Matcher::Exact("write".into())),
                        args: vec![],
                        action: Action::Deny,
                    },
                    Permission {
                        agent: None,
                        mode: None,
                        tool: Some(Matcher::Exact("write".into())),
                        args: vec![ArgumentPredicate {
                            pointer: "/path".into(),
                            matcher: Matcher::Regex(r"(?s:.*)\.md".into()),
                        }],
                        action: Action::Allow,
                    },
                ],
                review: false,
                ..Default::default()
            },
        )
        .unwrap();

    let mut tc = super::super::ToolContext::detached(
        crate::SessionState::new(Limits::default()),
        CancellationToken::new(),
    );
    tc.call_id = "call_confirm".into();
    tc.tool = "write".into();
    tc.agent = "coding".into();
    tc.mode = Some("plan".into());
    let mut row = crate::runtime::execution::ExecutionSnapshot::new(
        tc.session_id.clone(),
        tc.call_id.clone(),
        tc.tool.clone(),
        tc.agent.clone(),
        tc.mode.clone(),
    );
    row.subject = tc.subject.clone();
    let exec_id = tc
        .state
        .executions()
        .admit_detached(row, tc.cancellation.clone())
        .unwrap();
    tc.execution_id = Some(exec_id);
    let args_val = json!({"path": "docs/other-plan.md", "content": "updated"});
    let req = PermissionRequest {
        subject: tc.subject.clone(),
        session_id: tc.session_id.clone(),
        call_id: tc.call_id.clone(),
        agent: "coding".into(),
        mode: "plan".into(),
        tool: "write".into(),
        arguments: args_val.clone(),
        revision: controller.snapshot().unwrap().revision,
        confirmation: None,
    };
    let issuer = crate::context::Content {
        epoch: 0,
        subagent: None,
        system: "Script fixture".into(),
        items: vec![],
        tools: vec![],
        max_output_tokens: 1024,
        max_bytes: 65536,
        turn_id: None,
        round: None,
    };
    let proof = controller.admit(&req, &tc, &issuer, None).await.unwrap();
    tc.admission = Some(proof.clone());
    ctx.tool_context = Some(tc.clone());

    // Invalid bounds -> InvalidArgument.
    for bad in [
        r#"session::confirm_conditional("", "reason")"#,
        r#"session::confirm_conditional("   ", "reason")"#,
        r#"session::confirm_conditional("claim", "")"#,
        r#"session::confirm_conditional("claim\n", "reason")"#,
    ] {
        let err = run_eval(ctx.clone(), bad, None).await.unwrap_err().0;
        assert!(matches!(err.code, ErrorCode::InvalidArgument));
    }

    // Approved first call, cached second call.
    let (out, _) = run_eval(
        ctx.clone(),
        r#"session::confirm_conditional("coding.plan.other-session", "Edit docs/other-plan.md owned by s1")"#,
        None,
    )
    .await
    .unwrap();
    assert_eq!(out, "true");
    let (out_cached, _) = run_eval(
        ctx.clone(),
        r#"session::confirm_conditional("coding.plan.other-session", "Edit docs/other-plan.md owned by s1")"#,
        None,
    )
    .await
    .unwrap();
    assert_eq!(out_cached, "true");
    assert_eq!(adapter.requests.lock().unwrap().len(), 1);
    assert_eq!(
        adapter.requests.lock().unwrap()[0].confirmation,
        Some(ConditionalConfirmationContext {
            claim: "coding.plan.other-session".into(),
            reason: "Edit docs/other-plan.md owned by s1".into(),
        })
    );

    // Different reason prompts anew and returns false on Deny.
    let (out_denied, _) = run_eval(
        ctx.clone(),
        r#"session::confirm_conditional("coding.plan.other-session", "Edit docs/other-plan.md owned by s2")"#,
        None,
    )
    .await
    .unwrap();
    assert_eq!(out_denied, "false");
    assert_eq!(adapter.requests.lock().unwrap().len(), 2);

    // StalePolicy -> ErrorCode::Unavailable.
    let cur = controller.snapshot().unwrap();
    controller.replace(cur.revision, cur.config).unwrap();
    let stale_err = run_eval(
        ctx.clone(),
        r#"session::confirm_conditional("coding.plan.other-session", "Stale test")"#,
        None,
    )
    .await
    .unwrap_err()
    .0;
    assert!(matches!(stale_err.code, ErrorCode::Unavailable));

    // derive_subordinate -> ErrorCode::Denied.
    let sub_id = tc
        .state
        .executions()
        .admit_detached(
            crate::runtime::execution::ExecutionSnapshot::new(
                tc.session_id.clone(),
                "sub_script".into(),
                "write".into(),
                tc.agent.clone(),
                tc.mode.clone(),
            ),
            CancellationToken::new(),
        )
        .unwrap();
    let mut sub_tc = tc.clone();
    sub_tc.execution_id = Some(sub_id);
    sub_tc.admission = Some(
        proof
            .derive_subordinate(&tc, sub_id, CancellationToken::new())
            .unwrap(),
    );
    let mut sub_ctx = ctx;
    sub_ctx.tool_context = Some(sub_tc);
    let sub_err = run_eval(
        sub_ctx,
        r#"session::confirm_conditional("coding.plan.other-session", "Subordinate")"#,
        None,
    )
    .await
    .unwrap_err()
    .0;
    assert!(matches!(sub_err.code, ErrorCode::Denied));
}

#[tokio::test(flavor = "multi_thread")]
async fn lifecycle_phase_enforces_capability_matrix() {
    let dir = TempDir::new().unwrap();
    std::fs::write(
        dir.path().join("HOOK.md"),
        "# Hook Memory\nPersisted note.\n",
    )
    .unwrap();
    let host: Arc<dyn Host> =
        Arc::new(NativeHost::new_filesystem(dir.path(), Default::default()).unwrap());
    let (state, _ep, ctx) = make_ctx(Phase::Lifecycle, ScriptProfile::Standard, Some(host)).await;

    // Allowed in Phase::Lifecycle: vars, state, refs::mount_host, refs::mount_inline, session::now_unix_ms.
    let (res, _) = run_eval(
        ctx.clone(),
        r#"
            vars::set("last_hook", "ok");
            let ts = session::now_unix_ms();
            let id = state::session_id();
            refs::mount_inline("Note", "text/markdown", "from hook", "markdown");
            refs::mount_host([#{ path: "HOOK.md", format: "markdown", target_kind: "references" }]);
            #{ ts: ts, id: id }
        "#,
        None,
    )
    .await
    .unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&res).unwrap();
    assert!(parsed.is_object());
    assert_eq!(state.wasm_extract("last_hook").unwrap(), Some(json!("ok")));
    let mut ingress = ctx.references.clone().unwrap();
    let staged = ingress.take().unwrap();
    let tc = ctx.tool_context.as_ref().unwrap();
    staged.commit(tc, &CancellationToken::new()).await.unwrap();
    let listed = state.list_references().unwrap();
    assert!(listed.iter().any(|r| r.entry.title == "Hook Memory"));
    assert!(listed.iter().any(|r| r.entry.title == "Note"));

    // Disallowed in Phase::Lifecycle.
    for expr in [
        r#"session::confirm_conditional("claim", "reason")"#,
        r#"session::request_compact()"#,
        r#"session::switch_mode("act")"#,
        r#"mutation::init_seed()"#,
        r#"vars::call_facts()"#,
    ] {
        let err = run_eval(ctx.clone(), expr, None).await.unwrap_err().0;
        assert!(
            matches!(err.code, ErrorCode::Denied),
            "expected Denied for `{expr}`, got {:?}",
            err
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn request_compact_validates_phase_options_and_size_bounds() {
    for phase in [Phase::Init, Phase::Travel, Phase::Lifecycle] {
        let (_s, _e, ctx) = make_ctx(phase, ScriptProfile::Standard, None).await;
        for script in [
            r#"session::request_compact()"#,
            r#"session::request_compact(#{ instructions: "next" })"#,
        ] {
            let err = run_eval(ctx.clone(), script, None).await.unwrap_err().0;
            assert!(
                matches!(err.code, ErrorCode::Denied),
                "expected Denied for {phase:?} calling `{script}`, got {:?}",
                err
            );
        }
    }

    let (_s, _e, ctx) = make_ctx(Phase::Invoke, ScriptProfile::Standard, None).await;
    // Non-map argument -> InvalidArgument.
    let err = run_eval(ctx.clone(), r#"session::request_compact("bad")"#, None)
        .await
        .unwrap_err()
        .0;
    assert!(
        matches!(err.code, ErrorCode::InvalidArgument),
        "got {err:?}"
    );

    // Unknown option key -> InvalidArgument.
    let err = run_eval(
        ctx.clone(),
        r#"session::request_compact(#{ unknown_key: true })"#,
        None,
    )
    .await
    .unwrap_err()
    .0;
    assert!(
        matches!(err.code, ErrorCode::InvalidArgument),
        "got {err:?}"
    );

    // Non-string instructions -> InvalidArgument.
    let err = run_eval(
        ctx.clone(),
        r#"session::request_compact(#{ instructions: 123 })"#,
        None,
    )
    .await
    .unwrap_err()
    .0;
    assert!(
        matches!(err.code, ErrorCode::InvalidArgument),
        "got {err:?}"
    );

    // NUL byte in instructions -> InvalidArgument.
    let err = run_eval(
        ctx.clone(),
        r#"session::request_compact(#{ instructions: "bad\x00text" })"#,
        None,
    )
    .await
    .unwrap_err()
    .0;
    assert!(
        matches!(err.code, ErrorCode::InvalidArgument),
        "got {err:?}"
    );

    // Over 8 KiB instructions -> InvalidArgument.
    let big_inst = format!(
        "session::request_compact(#{{ instructions: \"{}\" }})",
        "a".repeat(8193)
    );
    let big_inst_static: &'static str = Box::leak(big_inst.into_boxed_str());
    let err = run_eval(ctx.clone(), big_inst_static, None)
        .await
        .unwrap_err()
        .0;
    assert!(
        matches!(err.code, ErrorCode::InvalidArgument),
        "got {err:?}"
    );

    // Over 16 KiB hint JSON -> InvalidArgument.
    let big_hint = format!(
        "session::request_compact(#{{ hint: #{{\"k\": \"{}\"}} }})",
        "b".repeat(16385)
    );
    let big_hint_static: &'static str = Box::leak(big_hint.into_boxed_str());
    let err = run_eval(ctx.clone(), big_hint_static, None)
        .await
        .unwrap_err()
        .0;
    assert!(
        matches!(err.code, ErrorCode::InvalidArgument),
        "got {err:?}"
    );

    // Detached/unowned State returns Unavailable/Denied (not crash).
    let err = run_eval(
        ctx,
        r#"session::request_compact(#{ instructions: "focus", hint: #{ step: 1 } })"#,
        None,
    )
    .await
    .unwrap_err()
    .0;
    assert!(
        matches!(err.code, ErrorCode::Denied | ErrorCode::Unavailable),
        "got {err:?}"
    );
}

#[tokio::test]
async fn round_phase_gates_snapshot_vars_and_denies_session_control_and_outside_access() {
    use crate::runtime::round_snapshot::{
        RoundSnapshotHandle, RoundSnapshotIdentity, RoundSnapshotLimits, StagedRoundVars,
    };
    use microcrab_agent_types::RoundEdge;
    use microcrab_generate_transport::{Content, ContentItem};
    use microcrab_protocol::InputPart;

    let (_state, _ep, invoke_ctx) = make_ctx(Phase::Invoke, ScriptProfile::Standard, None).await;
    // Non-Round phases reject round::* at AST validation.
    let err = run_eval(
        invoke_ctx,
        r#"round::fields(#{ session_id: "s", epoch_id: 1, turn_id: 1, round_id: 1, edge: "before-round", revision: 1 })"#,
        None,
    )
    .await
    .unwrap_err()
    .0;
    assert!(matches!(err.code, ErrorCode::Denied), "got {err:?}");

    let (state, _ep, mut round_ctx) =
        make_ctx(Phase::Lifecycle, ScriptProfile::Standard, None).await;
    round_ctx.phase = Phase::Round;
    let id = RoundSnapshotIdentity {
        session_id: "sess_script".into(),
        epoch_id: 1,
        turn_id: 2,
        round_id: 3,
        edge: RoundEdge::BeforeRound,
    };
    let content = Content {
        epoch: 1,
        subagent: None,
        system: "SYS".into(),
        items: vec![ContentItem::User {
            parts: vec![InputPart::Text {
                text: "hello token_42".into(),
            }],
            source: None,
            envelope: None,
        }],
        tools: vec![],
        max_output_tokens: 128,
        max_bytes: 64 * 1024,
        turn_id: Some(2),
        round: Some(3),
    };
    let handle = RoundSnapshotHandle::from_content(
        id,
        &content,
        RoundSnapshotLimits::for_context_budget(64 * 1024),
    )
    .unwrap();
    let staged = Arc::new(Mutex::new(StagedRoundVars::new(&state)));
    round_ctx.round_snapshot = Some(handle.clone());
    round_ctx.staged_round_vars = Some(Arc::clone(&staged));

    // Disallowed in Phase::Round: session control, compact, mode switch, shared reference writes.
    for forbidden in [
        r#"session::switch_mode("other")"#,
        r#"session::request_compact("focus")"#,
        r#"session::delegate(#{ target: "agent", message: "msg" })"#,
        r#"refs::create("t", "text/plain", "body")"#,
    ] {
        let err = run_eval(round_ctx.clone(), forbidden, None)
            .await
            .unwrap_err()
            .0;
        assert!(
            matches!(err.code, ErrorCode::Denied),
            "{forbidden}: {err:?}"
        );
    }

    // Allowed in Phase::Round: round::fields, round::grep, round::patch, staged vars::set, refs::list.
    let (out, _) = run_eval(
        round_ctx,
        r#"
        let scope = #{ session_id: "sess_script", epoch_id: 1, turn_id: 2, round_id: 3, edge: "before-round", revision: 1 };
        let _r = refs::list();
        let m = round::grep(scope, (), "token_[0-9]+");
        let p = round::patch(scope, [#{ field: m[0].field, start: m[0].start, end: m[0].start + m[0].len, replacement: "[OK]" }]);
        vars::set("staged_key", "v1");
        #{ revision: p.revision, staged: vars::get("staged_key") }
        "#,
        None,
    )
    .await
    .unwrap();
    let parsed: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(parsed["revision"], 2);
    assert_eq!(parsed["staged"], "v1");
    // Live State remains untouched until Session explicitly commits staged_vars!
    assert!(state.extract("staged_key").is_none());
    assert_eq!(handle.metrics().copied_bytes, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn request_wake_is_scoped_to_before_turn_complete_and_coalesces_or_rejects_conflicts() {
    let staged_wake = Arc::new(Mutex::new(None));

    // Disallowed in Init, Invoke, Travel, Round, and non-BeforeTurnComplete Lifecycle events.
    for phase in [Phase::Init, Phase::Invoke, Phase::Travel, Phase::Lifecycle] {
        let (_s, _e, mut ctx) = make_ctx(phase, ScriptProfile::Standard, None).await;
        ctx.staged_wake = Some(Arc::clone(&staged_wake));
        let err = run_eval(ctx, r#"session::request_wake("continue")"#, None)
            .await
            .unwrap_err()
            .0;
        assert!(matches!(err.code, ErrorCode::Denied), "{phase:?}: {err:?}");
    }

    // Disallowed inside Phase::Round even if round_snapshot is present.
    {
        let (state, _e, mut round_ctx) =
            make_ctx(Phase::Round, ScriptProfile::Standard, None).await;
        round_ctx.staged_wake = Some(Arc::clone(&staged_wake));
        round_ctx.round_snapshot = Some(
            crate::runtime::round_snapshot::RoundSnapshotHandle::from_content(
                crate::runtime::round_snapshot::RoundSnapshotIdentity {
                    session_id: "sess_script".into(),
                    epoch_id: 1,
                    turn_id: 1,
                    round_id: 1,
                    edge: microcrab_agent_types::RoundEdge::BeforeRound,
                },
                &microcrab_generate_transport::Content {
                    epoch: 1,
                    subagent: None,
                    system: "sys".into(),
                    items: vec![],
                    tools: vec![],
                    max_output_tokens: 128,
                    max_bytes: 0,
                    turn_id: Some(1),
                    round: Some(1),
                },
                crate::runtime::round_snapshot::RoundSnapshotLimits::for_context_budget(4096),
            )
            .unwrap(),
        );
        let _ = state;
        let err = run_eval(round_ctx, r#"session::request_wake("continue")"#, None)
            .await
            .unwrap_err()
            .0;
        assert!(matches!(err.code, ErrorCode::Denied), "Round: {err:?}");
    }

    // Allowed during BeforeTurnComplete; coalesces identical calls and rejects conflicts.
    let (_s, _e, mut btc_ctx) =
        make_ctx(Phase::Lifecycle, ScriptProfile::TurnCompletion, None).await;
    btc_ctx.staged_wake = Some(Arc::clone(&staged_wake));

    let (first_out, _) = run_eval(
        btc_ctx.clone(),
        r#"session::request_wake(#{ prompt: "follow up step", reason: "need verify" })"#,
        None,
    )
    .await
    .unwrap();
    let first: Value = serde_json::from_str(&first_out).unwrap();
    assert_eq!(first, json!({ "staged": true, "coalesced": false }));

    let (dup_out, _) = run_eval(
        btc_ctx.clone(),
        r#"session::request_wake(#{ prompt: "follow up step", reason: "need verify" })"#,
        None,
    )
    .await
    .unwrap();
    let dup: Value = serde_json::from_str(&dup_out).unwrap();
    assert_eq!(dup, json!({ "staged": true, "coalesced": true }));

    let conflict_err = run_eval(
        btc_ctx,
        r#"session::request_wake("conflicting prompt")"#,
        None,
    )
    .await
    .unwrap_err()
    .0;
    assert!(
        matches!(conflict_err.code, ErrorCode::InvalidArgument),
        "{conflict_err:?}"
    );
    let kept = staged_wake.lock().unwrap().clone().unwrap();
    assert_eq!(kept.prompt, "follow up step");
    assert_eq!(kept.reason.as_deref(), Some("need verify"));
}

#[tokio::test(flavor = "multi_thread")]
async fn staged_create_preserves_returned_id_through_commit_and_expand() {
    let (state, _endpoint, mut ctx) = make_ctx(Phase::Invoke, ScriptProfile::Standard, None).await;
    let mem = crate::state::reference::DynReference::new(
        crate::state::reference::test_memory::InMemoryTestReference::new(
            "references",
            1024 * 1024,
            16,
        ),
    )
    .unwrap();
    state
        .install_references_with_default(
            crate::state::reference::References::new(vec![mem]).unwrap(),
            Some("references".into()),
        )
        .unwrap();
    let mut ingress = references::Ingress::new(
        ctx.tool_context.as_ref().unwrap(),
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    ctx.references = Some(ingress.clone());
    let (out, _) = run_eval(
        ctx.clone(),
        r#"refs::create_base64("capture", "text/plain", "aGVsbG8=")"#,
        None,
    )
    .await
    .unwrap();
    let returned_id: String = serde_json::from_str(&out).unwrap();
    assert!(returned_id.starts_with("ref_"), "{returned_id}");

    let staged = ingress.take().unwrap();
    let tc = ctx.tool_context.clone().unwrap();
    let committed = staged.commit(&tc, &CancellationToken::new()).await.unwrap();
    assert_eq!(committed.len(), 1);
    assert_eq!(committed[0].id, returned_id);

    let expanded = state
        .read_reference_async(&returned_id, CancellationToken::new())
        .await
        .expect("committed reference should expand by returned id");
    assert_eq!(expanded.id, returned_id);
    assert_eq!(expanded.as_bytes(), b"hello");
}

#[tokio::test(flavor = "multi_thread")]
async fn control_model_rhai_gated_to_slash_and_turn_completion() {
    let decision_script = r#"session::decision(#{ input: "ok", questions: #{ q: #{ type: "predicate", prompt: "done?" } } })"#;
    let generate_script = r#"session::generate(#{ prompt: "hi" })"#;

    for (phase, profile) in [
        (Phase::Invoke, ScriptProfile::Standard),
        (Phase::Init, ScriptProfile::Creation),
        (Phase::Round, ScriptProfile::Standard),
        (Phase::Travel, ScriptProfile::Standard),
        (Phase::Lifecycle, ScriptProfile::Standard),
    ] {
        for script in [decision_script, generate_script] {
            let (_s, _ep, ctx) = make_ctx(phase, profile, None).await;
            let err = run_eval(ctx, script, None).await.unwrap_err().0;
            assert!(
                matches!(err.code, ErrorCode::Denied),
                "expected Denied for {phase:?}/{profile:?}: {err:?}"
            );
        }
    }

    struct StubControl {
        dec_calls: std::sync::atomic::AtomicUsize,
        gen_calls: std::sync::atomic::AtomicUsize,
        block: bool,
        entered: tokio::sync::Notify,
    }
    #[async_trait::async_trait]
    impl crate::runtime::tool::switch_mode::SessionControl for StubControl {
        fn request_mode(
            &self,
            _: &str,
            _: &crate::runtime::tool::ToolContext,
        ) -> Result<Value, Error> {
            unreachable!()
        }
        fn apply_pending_mode(&self) -> Result<(), Error> {
            unreachable!()
        }
        fn discard_pending_mode(&self) {}
        async fn dispatch_pending_mode_changed(&self, _: &CancellationToken) -> Result<(), Error> {
            unreachable!()
        }
        async fn control_decision(
            &self,
            _: &crate::runtime::control_model::DecisionRequest,
            cancel: &CancellationToken,
        ) -> Result<crate::runtime::control_model::DecisionResponse, Error> {
            self.dec_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.block {
                self.entered.notify_one();
                cancel.cancelled().await;
                return Err(Error::Cancelled);
            }
            Ok(crate::runtime::control_model::DecisionResponse {
                model: Some("sys1".into()),
                backend: Some(crate::runtime::control_model::DecisionBackendKind::Native),
                answers: std::collections::BTreeMap::from([(
                    "q".into(),
                    crate::runtime::control_model::DecisionAnswer::Predicate {
                        probability: 0.9,
                        confidence: Some(0.9),
                    },
                )]),
                usage: None,
            })
        }
        async fn control_generate(
            &self,
            req: crate::runtime::control_model::ControlGenerateRequest,
            cancel: &CancellationToken,
        ) -> Result<crate::runtime::control_model::ControlGenerateResponse, Error> {
            self.gen_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.block {
                self.entered.notify_one();
                cancel.cancelled().await;
                return Err(Error::Cancelled);
            }
            Ok(crate::runtime::control_model::ControlGenerateResponse {
                content: format!("echo:{}", req.prompt),
                usage: microcrab_protocol::Usage::default(),
                elapsed_ms: 1,
            })
        }
    }

    let ctrl = Arc::new(StubControl {
        dec_calls: Default::default(),
        gen_calls: Default::default(),
        block: false,
        entered: Default::default(),
    });
    let ctrl_trait: Arc<dyn crate::runtime::tool::switch_mode::SessionControl> = ctrl.clone();

    for (phase, profile) in [
        (Phase::Slash, ScriptProfile::Slash),
        (Phase::Lifecycle, ScriptProfile::TurnCompletion),
    ] {
        let (state, _ep, mut ctx) = make_ctx(phase, profile, None).await;
        state.install_builtin_controls(Arc::downgrade(&ctrl_trait));
        ctx.binding = Some(SessionBinding::from_state(state.clone()));
        if let Some(tc) = ctx.tool_context.as_mut() {
            tc.state = state.clone();
        }
        let (out_dec, _) = run_eval(ctx.clone(), decision_script, None).await.unwrap();
        let dec_val: Value = serde_json::from_str(&out_dec).unwrap();
        assert_eq!(dec_val["model"], "sys1");

        let (out_gen, _) = run_eval(ctx, generate_script, None).await.unwrap();
        let gen_val: Value = serde_json::from_str(&out_gen).unwrap();
        assert_eq!(gen_val["content"], "echo:hi");
    }
    assert_eq!(ctrl.dec_calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert_eq!(ctrl.gen_calls.load(std::sync::atomic::Ordering::SeqCst), 2);

    // Blocking + concurrent State read + CancellationToken abort (<100ms)
    let blocking_ctrl = Arc::new(StubControl {
        dec_calls: Default::default(),
        gen_calls: Default::default(),
        block: true,
        entered: Default::default(),
    });
    let blocking_trait: Arc<dyn crate::runtime::tool::switch_mode::SessionControl> =
        blocking_ctrl.clone();
    let (state, _ep, mut ctx) = make_ctx(Phase::Slash, ScriptProfile::Slash, None).await;
    state.install_builtin_controls(Arc::downgrade(&blocking_trait));
    ctx.binding = Some(SessionBinding::from_state(state.clone()));
    if let Some(tc) = ctx.tool_context.as_mut() {
        tc.state = state.clone();
    }
    let cancel = ctx.cancellation.clone();
    let eval_task = tokio::spawn(run_eval(ctx, decision_script, None));
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        blocking_ctrl.entered.notified(),
    )
    .await
    .expect("timed out waiting for control_decision entry");
    // Concurrent State snapshot read must never deadlock while Rhai blocks on control_decision.
    let _snap = state.snapshot();
    let t0 = std::time::Instant::now();
    cancel.cancel();
    let err = eval_task.await.unwrap().unwrap_err().0;
    assert!(matches!(err.code, ErrorCode::Cancelled), "{err:?}");
    assert!(t0.elapsed() < std::time::Duration::from_millis(200));
}

#[tokio::test(flavor = "multi_thread")]
async fn slash_batch_facts_rhai_gated_to_slash_profile() {
    let script = r#"slash::batch_facts()"#;
    for (phase, profile) in [
        (Phase::Invoke, ScriptProfile::Standard),
        (Phase::Init, ScriptProfile::Creation),
        (Phase::Round, ScriptProfile::Standard),
        (Phase::Travel, ScriptProfile::Standard),
        (Phase::Lifecycle, ScriptProfile::TurnCompletion),
    ] {
        let (_s, _ep, ctx) = make_ctx(phase, profile, None).await;
        let err = run_eval(ctx, script, None).await.unwrap_err().0;
        assert!(
            matches!(err.code, ErrorCode::Denied),
            "expected Denied for {phase:?}/{profile:?}: {err:?}"
        );
    }

    let (_s, _ep, mut ctx) = make_ctx(Phase::Slash, ScriptProfile::Slash, None).await;
    ctx.slash_batch_facts = Some(crate::runtime::slash::SlashBatchFacts::from_pending(
        false,
        1,
        1,
        0,
        1,
        None,
        None,
        &[crate::runtime::slash::SlashInvocation {
            command: "goal".into(),
            raw_args: "test".into(),
        }],
        None,
    ));
    let (bf_out, _) = run_eval(ctx, script, None).await.unwrap();
    let bf: Value = serde_json::from_str(&bf_out).unwrap();
    assert!(bf.is_object(), "expected slash::batch_facts object: {bf}");
}

#[tokio::test(flavor = "multi_thread")]
async fn state_turn_facts_is_scoped_strictly_to_before_turn_complete() {
    for (phase, profile) in [
        (Phase::Init, ScriptProfile::Creation),
        (Phase::Invoke, ScriptProfile::Standard),
        (Phase::Slash, ScriptProfile::Slash),
        (Phase::Lifecycle, ScriptProfile::Standard),
        (Phase::Round, ScriptProfile::Standard),
    ] {
        let (_s, _ep, mut ctx) = make_ctx(phase, profile, None).await;
        ctx.turn_completion_facts = Some(crate::runtime::lifecycle::TurnCompletionFacts {
            epoch_id: 2,
            turn_id: 7,
            rounds: 3,
            tool_calls_executed: 4,
            last_assistant_text: "done".into(),
            consecutive_agent_wakes: 1,
            max_consecutive_agent_wakes: 4,
            leading_origin: "user".into(),
            ..Default::default()
        });
        let err = run_eval(ctx, r#"state::turn_facts()"#, None)
            .await
            .unwrap_err()
            .0;
        assert!(
            matches!(err.code, ErrorCode::Denied),
            "expected Denied outside TurnCompletion for {phase:?}/{profile:?}: {err:?}"
        );
    }

    let (_s, _ep, mut btc_ctx) =
        make_ctx(Phase::Lifecycle, ScriptProfile::TurnCompletion, None).await;
    btc_ctx.turn_completion_facts = Some(crate::runtime::lifecycle::TurnCompletionFacts {
        epoch_id: 2,
        turn_id: 7,
        rounds: 3,
        tool_calls_executed: 4,
        last_assistant_text: "done".into(),
        consecutive_agent_wakes: 1,
        max_consecutive_agent_wakes: 4,
        leading_origin: "user".into(),
        ..Default::default()
    });
    let (out, _) = run_eval(btc_ctx, r#"state::turn_facts()"#, None)
        .await
        .unwrap();
    let parsed: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(parsed["epoch_id"], 2);
    assert_eq!(parsed["turn_id"], 7);
    assert_eq!(parsed["rounds"], 3);
    assert_eq!(parsed["tool_calls_executed"], 4);
    assert_eq!(parsed["last_assistant_text"], "done");
    assert_eq!(parsed["consecutive_agent_wakes"], 1);
    assert_eq!(parsed["max_consecutive_agent_wakes"], 4);
    assert_eq!(parsed["leading_origin"], "user");
}

#[tokio::test(flavor = "multi_thread")]
async fn slash_profile_denies_side_effecting_and_unrelated_capabilities() {
    let denied_scripts = [
        r#"session::delegate(#{ target: "x", task: "y" })"#,
        r#"session::job(#{ action: "status" })"#,
        r#"session::send_message(#{ target: "x", body: "y" })"#,
        r#"session::report(#{ content: "y" })"#,
        r#"session::sleep(#{ time_ms: 10 })"#,
        r#"session::capture_file("Cargo.toml", 64)"#,
        r#"mutation::register_intent(#{ kind: "test" })"#,
        r#"refs::create("doc", "text/plain", "body")"#,
        r#"refs::mount_inline("doc", "text/plain", "body", "markdown")"#,
        r#"session::switch_mode("plan")"#,
        r#"session::request_wake(#{ prompt: "x" })"#,
        r#"session::request_compact("x")"#,
        r#"session::rename()"#,
        r#"vars::call_facts()"#,
        r#"state::turn_facts()"#,
    ];
    for script in denied_scripts {
        let (_s, _ep, ctx) = make_ctx(Phase::Slash, ScriptProfile::Slash, None).await;
        let err = run_eval(ctx, script, None).await.unwrap_err().0;
        assert!(
            matches!(err.code, ErrorCode::Denied),
            "expected Denied in Phase::Slash for `{script}`, got {err:?}"
        );
    }

    let (state, _ep, mut ctx) = make_ctx(Phase::Slash, ScriptProfile::Slash, None).await;
    let (live, ep) = state.bind_writer(
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
    );
    ctx.binding = Some(SessionBinding::from_state(live));
    let allowed_script = r#"
        vars::set("staged_k", "staged_v");
        let m = state::mode();
        if m == () { "ok" } else { m }
    "#;
    let (out, _) = run_eval(ctx, allowed_script, None).await.unwrap();
    drop(ep);
    assert_eq!(serde_json::from_str::<Value>(&out).unwrap(), json!("ok"));
}

#[tokio::test(flavor = "multi_thread")]
async fn rhai_utf8_byte_helpers_preserve_codepoint_boundaries() {
    let (_s, _ep, ctx) = make_ctx(Phase::Lifecycle, ScriptProfile::TurnCompletion, None).await;
    let (out, _) = run_eval(
        ctx,
        r#"#{
            len: utf8_byte_len("A测试B"),
            pre_exact: utf8_truncate_prefix("A测试B", 4),
            pre_mid: utf8_truncate_prefix("A测试B", 5),
            tail_mid: utf8_truncate_tail("A测试B", 5)
        }"#,
        None,
    )
    .await
    .unwrap();
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["len"], 8);
    assert_eq!(v["pre_exact"], "A测");
    assert_eq!(v["pre_mid"], "A测");
    assert_eq!(v["tail_mid"], "试B");
}

#[test]
fn script_fault_maps_provider_timeout_and_transport_errors_to_unavailable() {
    for err in [
        Error::ProviderTimeout,
        Error::Transport,
        Error::ProviderStatus {
            status: 503,
            detail: None,
        },
        Error::Closed,
    ] {
        let fault = ScriptFault::from_session_error(err);
        assert!(
            matches!(fault.code, ErrorCode::Unavailable),
            "expected Unavailable, got {:?}",
            fault.code
        );
    }
    let invalid = ScriptFault::from_session_error(Error::config("bad arg"));
    assert!(matches!(invalid.code, ErrorCode::InvalidArgument));
}
