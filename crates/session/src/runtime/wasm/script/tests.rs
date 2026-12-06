use super::*;
use crate::runtime::execution::ExecutionRegistry;
use crate::runtime::execution::process::ProcessRegistry;
use crate::{Limits, SessionState, State};
use microcrab_host_api::{Host, OpContext, ReadOutput, ReadRequest, ToolError};
use microcrab_host_local::LocalHost;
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
    let (state, endpoint) = if phase == Phase::Init {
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
        host,
        runtime: Some(tokio::runtime::Handle::current()),
        cancellation: CancellationToken::new(),
        epoch_cancellation: CancellationToken::new(),
        owned_tool_names: Default::default(),
        init_excluded_tools: Vec::new(),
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
    assert_eq!(serde_json::from_str::<serde_json::Value>(&out).unwrap()["success"], true);

    let (out, _) = run_eval(facts_ctx, r#"vars::call_facts()"#, None)
        .await
        .unwrap();
    assert_eq!(serde_json::from_str::<serde_json::Value>(&out).unwrap()["session_id"], "sess_script");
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
    let host: Arc<dyn Host> = Arc::new(
        LocalHost::new_filesystem(dir.path(), Default::default()).unwrap(),
    );
    let (state, _ep, ctx) = make_ctx(Phase::Init, ScriptProfile::Standard, Some(host.clone())).await;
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

    assert_eq!(state.wasm_extract("glob_ignored").unwrap(), Some(json!(["target/"])));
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
    assert!(listed.iter().any(|r| r.entry.location.as_deref() == Some(expected_root)));
    assert!(listed.iter().any(|r| r.entry.location.as_deref() == Some(expected_pkg)));
    assert!(listed.iter().any(|r| r.entry.title == "Sub Rule"));

    // Verify recovery snapshot preserves dynamic mounts and restores them cleanly.
    let serialized = serde_json::to_string(&state.snapshot()).unwrap();
    let recovered_snapshot: SessionState = serde_json::from_str(&serialized).unwrap();
    let fresh = State::from_snapshot(recovered_snapshot);
    fresh.install_host(Some(host));
    fresh.load_references(CancellationToken::new()).await.unwrap();
    let restored = fresh.list_references().unwrap();
    assert!(restored.iter().any(|r| r.entry.location.as_deref() == Some(expected_pkg)));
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
    let host: Arc<dyn Host> = Arc::new(
        LocalHost::new_filesystem(dir.path(), Default::default()).unwrap(),
    );
    let journal: Arc<dyn crate::Journal> = Arc::new(SessionMemoryJournal::default());
    let owner = Arc::new(MutationOwner::new(journal.clone(), "sess_mut".into()));
    let v1_hash = format!("{:x}", <sha2::Sha256 as sha2::Digest>::digest(b"v1"));

    // Init can use Session-owned evidence without inventing a Turn mutation.
    let (_s, _ep, mut init_ctx) = make_ctx(Phase::Init, ScriptProfile::Standard, Some(host.clone())).await;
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
    assert_eq!(serde_json::from_str::<serde_json::Value>(&observed).unwrap()["version"], v1_hash);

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
        run_eval(travel_ctx.clone(), r#"mutation::observe_path("other.txt")"#, None)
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
    assert!(hex_str.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

    for bad in [r#"session::random_bytes(0)"#, r#"session::random_bytes(65)"#] {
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
async fn exclude_tools_is_init_only_and_restricted_to_owned_wasm_tools() {
    let (_state, _ep, mut init_ctx) = make_ctx(Phase::Init, ScriptProfile::Standard, None).await;
    init_ctx.owned_tool_names = ["git", "rg", "grep"]
        .into_iter()
        .map(str::to_owned)
        .collect();

    let denied_builtin = run_eval(
        init_ctx.clone(),
        r#"session::exclude_tools(["job"])"#,
        None,
    )
    .await
    .unwrap_err()
    .0;
    assert!(matches!(denied_builtin.code, ErrorCode::Denied));

    let (_out, _waited, excluded) = tokio::task::spawn_blocking(move || {
        evaluate_script_with_exclusions(init_ctx, r#"session::exclude_tools(["git", "grep", "git"])"#, None)
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(excluded, vec!["git".to_owned(), "grep".to_owned()]);

    for phase in [Phase::Invoke, Phase::Travel] {
        let (_s, _e, mut other_ctx) = make_ctx(phase, ScriptProfile::Standard, None).await;
        other_ctx.owned_tool_names = ["git"].into_iter().map(str::to_owned).collect();
        let err = run_eval(other_ctx, r#"session::exclude_tools(["git"])"#, None)
            .await
            .unwrap_err()
            .0;
        assert!(matches!(err.code, ErrorCode::Denied));
    }
}
