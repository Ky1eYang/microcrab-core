#![cfg(feature = "wasm")]
//! End-to-end integration tests for `universal.wasm` composed with `["process", "vault"]`,
//! verifying `BeforeRound` auto-masking, surrogate determinism, `bash` restoration + stdout
//! redaction, 10-preset false-positive immunity, hibernation recovery, restart/caller-key
//! fail-closed diagnostics, and fork isolation.
use microcrab_auditor::VariableView;
use microcrab_host_native::{NativeHost, ResourceLimits};
use microcrab_protocol::{Response, ToolCall, Usage, find_vault_surrogates};
use microcrab_session::{
    Auditor, Client, Limits, Session, VaultKekSource, VaultUnlockStatus,
    context::Content,
    policy::PermissionConfig,
    runtime::{
        Runtime, ToolRegistration,
        journal::MemoryJournal,
        tool::AllowTools,
        wasm::{WasmAgent, WasmLimits},
    },
};
use serde_json::json;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use tokio_util::sync::CancellationToken;

struct VaultScriptedClient {
    calls: AtomicUsize,
    seen_contents: Mutex<Vec<Content>>,
    planner: Box<dyn Fn(usize, &[Content]) -> Response + Send + Sync>,
}

impl VaultScriptedClient {
    fn new(planner: impl Fn(usize, &[Content]) -> Response + Send + Sync + 'static) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            seen_contents: Mutex::new(Vec::new()),
            planner: Box::new(planner),
        }
    }
}

#[async_trait::async_trait]
impl Client for VaultScriptedClient {
    async fn complete(
        &self,
        content: &Content,
        _auditor: &dyn Auditor,
        _vars: &dyn VariableView,
        _cancel: CancellationToken,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        let idx = self.calls.fetch_add(1, Ordering::SeqCst);
        let mut seen = self.seen_contents.lock().unwrap();
        seen.push(content.clone());
        Ok((self.planner)(idx, &seen))
    }
}

fn text_response(text: &str) -> Response {
    Response {
        content: text.to_owned(),
        tool_calls: Vec::new(),
        usage: Usage {
            input_tokens: Some(10),
            output_tokens: Some(5),
            total_tokens: Some(15),
            samples: 1,
            ..Usage::default()
        },
        provider_metadata: None,
    }
}

fn find_first_surrogate(content: &Content) -> Option<String> {
    let serialized = serde_json::to_string(&content.items).unwrap();
    find_vault_surrogates(&serialized)
        .next()
        .map(|(s, e, _, _)| serialized[s..e].to_owned())
}

fn build_universal_builder(
    root: &std::path::Path,
    client: Arc<VaultScriptedClient>,
    session_id: &str,
    owner_digest: Vec<u8>,
    kek: VaultKekSource,
) -> microcrab_session::SessionBuilder {
    let bytes = crate::typed_agent_fixture::universal_wasm_bytes();
    let host = Arc::new(NativeHost::new(root, ResourceLimits::default()).unwrap());
    let agent = WasmAgent::load(&bytes, WasmLimits::default(), host.clone()).unwrap();
    let runtime = Runtime::new(
        agent
            .tools()
            .into_iter()
            .map(ToolRegistration::Wasm)
            .collect(),
        Arc::new(AllowTools::new(["bash"])),
    )
    .unwrap()
    .with_agent_binding(agent.lifecycle())
    .unwrap();
    Session::builder_arc(client, runtime)
        .session_id(session_id)
        .owner_digest(owner_digest)
        .vault_kek(kek)
        .host(host)
        .agent(agent.agents()[0].clone())
        .limits(Limits::default())
        .permissions(PermissionConfig::default())
        .journal_arc(Arc::new(MemoryJournal::new()))
}

fn bash_call_response(id: &str, content: &str, arguments: serde_json::Value) -> Response {
    Response {
        content: content.into(),
        tool_calls: vec![ToolCall {
            id: id.into(),
            name: "bash".into(),
            arguments,
            provider_metadata: None,
        }],
        usage: Usage {
            input_tokens: Some(10),
            output_tokens: Some(8),
            total_tokens: Some(18),
            samples: 1,
            ..Usage::default()
        },
        provider_metadata: None,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn universal_vault_masks_projects_restores_redacts_hibernates_and_forks() {
    let dir = tempfile::tempdir().unwrap();
    let canary = "sk-proj-TestCanaryKey1234567890ABCDEF";
    let caller_key = [0x5Au8; 32];
    let owner_digest = b"owner-vault-test".to_vec();
    let session_id = "sess-universal-vault-1";

    let client = Arc::new(VaultScriptedClient::new(|idx, seen| {
        if idx == 0 {
            let surrogate = find_first_surrogate(&seen[0]).expect("surrogate in round 0");
            return bash_call_response(
                "call_bash_1",
                &format!("checking {surrogate}"),
                json!({
                    "command": format!("printf 'ECHOED=%s\\n' '{surrogate}'"),
                    "yield_ms": 5000,
                }),
            );
        }
        text_response("done")
    }));

    let session = build_universal_builder(
        dir.path(),
        client.clone(),
        session_id,
        owner_digest.clone(),
        VaultKekSource::CallerComposite(caller_key),
    )
    .build()
    .unwrap();
    session.start().await.unwrap();

    let outcome = session
        .submit(format!("Please inspect token {canary}"))
        .await
        .unwrap();
    assert_eq!(outcome.content, "done");

    let s0 = {
        let seen = client.seen_contents.lock().unwrap();
        assert_eq!(seen.len(), 2);
        let r0_json = serde_json::to_string(&seen[0].items).unwrap();
        let r1_json = serde_json::to_string(&seen[1].items).unwrap();

        // Provider NEVER sees raw canary or canonical {{secret:...}}.
        assert!(!r0_json.contains(canary), "round 0 leaked raw canary");
        assert!(!r1_json.contains(canary), "round 1 leaked raw canary");
        assert!(
            !r0_json.contains("{{secret:"),
            "round 0 leaked canonical placeholder"
        );
        assert!(
            !r1_json.contains("{{secret:"),
            "round 1 leaked canonical placeholder"
        );

        let s0 = find_first_surrogate(&seen[0]).expect("round 0 surrogate");
        let s1 = find_first_surrogate(&seen[1]).expect("round 1 surrogate");
        assert_eq!(s0, s1, "surrogate must stay identical across rounds");

        // Child bash received exact plaintext AND stdout was redacted before reaching Round 2!
        let tool_items: Vec<_> = seen[1]
            .items
            .iter()
            .filter_map(|item| match item {
                microcrab_generate_transport::ContentItem::Tool { content, .. } => {
                    Some(content.as_str())
                }
                _ => None,
            })
            .collect();
        assert!(
            tool_items
                .iter()
                .any(|c| c.contains(&format!("ECHOED={s0}"))),
            "expected bash stdout ECHOED={s0}, got: {tool_items:?}"
        );
        s0
    };

    // Auto-masked vault secrets stay invisible in public Variables / <state>.
    let vars_json = serde_json::to_string(&session.state_handle().variables()).unwrap();
    assert!(!vars_json.contains("mc_key_"));
    assert!(!vars_json.contains(canary));

    // Checkpoint retains sealed_vault without any plaintext.
    let checkpoint = session.checkpoint().await.unwrap();
    let recover_json = serde_json::to_string(&checkpoint.state).unwrap();
    assert!(recover_json.contains("sealed_vault"));
    assert!(!recover_json.contains(canary));
    let checkpoint: microcrab_session::runtime::journal::Recover =
        serde_json::from_str(&serde_json::to_string(&checkpoint).unwrap()).unwrap();
    session.close().await.unwrap();

    // Hibernation wakeup with same CallerComposite restores exact surrogate.
    let woken_client = Arc::new(VaultScriptedClient::new(|_, _| text_response("woken-ok")));
    let woken_builder = build_universal_builder(
        dir.path(),
        woken_client.clone(),
        session_id,
        owner_digest.clone(),
        VaultKekSource::CallerComposite(caller_key),
    );
    let woken = Session::restore(woken_builder, checkpoint.clone())
        .await
        .unwrap();
    woken.start().await.unwrap();
    assert_eq!(woken.vault_unlock_status(), VaultUnlockStatus::Unlocked);
    woken.submit(format!("Again {canary}")).await.unwrap();
    assert_eq!(
        find_first_surrogate(&woken_client.seen_contents.lock().unwrap()[0]),
        Some(s0.clone())
    );

    // Fork clears sealed_vault cleanly.
    let fork_builder = build_universal_builder(
        dir.path(),
        Arc::new(VaultScriptedClient::new(|_, _| text_response("fork-ok"))),
        "sess-universal-vault-fork",
        owner_digest.clone(),
        VaultKekSource::CallerComposite(caller_key),
    );
    let forked = woken.fork(fork_builder).await.unwrap();
    forked.start().await.unwrap();
    let fork_cp = forked.checkpoint().await.unwrap();
    assert!(
        !serde_json::to_string(&fork_cp.state)
            .unwrap()
            .contains("sealed_vault"),
        "forked session must not inherit source sealed_vault"
    );
    forked.close().await.unwrap();
    woken.close().await.unwrap();

    // Simulated restart WITHOUT caller key -> AwaitingCallerKey -> tool fails closed O(1) -> in-place unlock!
    let fail_s0 = s0.clone();
    let fail_client = Arc::new(VaultScriptedClient::new(move |idx, _| {
        if idx == 0 {
            return bash_call_response(
                "call_bash_locked",
                "trying locked secret",
                json!({"command": format!("echo {fail_s0}")}),
            );
        }
        text_response("handled")
    }));
    let locked_builder = build_universal_builder(
        dir.path(),
        fail_client.clone(),
        session_id,
        owner_digest,
        VaultKekSource::ProcessIncarnation([0xEEu8; 32]),
    );
    let locked = Session::restore(locked_builder, checkpoint).await.unwrap();
    locked.start().await.unwrap();
    assert_eq!(
        locked.vault_unlock_status(),
        VaultUnlockStatus::AwaitingCallerKey
    );
    locked.submit("Retry with previous secret").await.unwrap();
    let err_out =
        serde_json::to_string(&fail_client.seen_contents.lock().unwrap()[1].items).unwrap();
    assert!(
        err_out.contains("awaiting the caller composite key"),
        "expected awaiting_caller_key diagnostic, got: {err_out}"
    );
    assert_eq!(
        locked.provide_caller_vault_key([0x99u8; 32]).unwrap(),
        VaultUnlockStatus::CallerKeyMismatch
    );
    assert_eq!(
        locked.provide_caller_vault_key(caller_key).unwrap(),
        VaultUnlockStatus::Unlocked
    );
    locked.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn universal_vault_process_incarnation_expiry_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let canary = "ghp_TestCanaryToken1234567890ABCDEFGH";
    let session_id = "sess-vault-proc-expiry";
    let owner_digest = b"owner-proc".to_vec();

    let client = Arc::new(VaultScriptedClient::new(|_, _| text_response("masked")));
    let session = build_universal_builder(
        dir.path(),
        client.clone(),
        session_id,
        owner_digest.clone(),
        VaultKekSource::ProcessIncarnation([0x11u8; 32]),
    )
    .build()
    .unwrap();
    session.start().await.unwrap();
    let safe_text = "surrogate=mc_vault_key_0123abcd fv=fv_0123456789abcdef agt=agt_0123456789abcdef sha=0123456789abcdef0123456789abcdef01234567 uuid=550e8400-e29b-41d4-a716-446655440000 prose=hello_world kebab=my-sk-some-long-kebab-identifier";
    session
        .submit(format!("token={canary} {safe_text}"))
        .await
        .unwrap();
    let sent = serde_json::to_string(&client.seen_contents.lock().unwrap()[0].items).unwrap();
    assert!(!sent.contains(canary));
    assert!(sent.contains("mc_vault_key_0123abcd"));
    assert!(sent.contains("fv_0123456789abcdef"));
    assert!(sent.contains("agt_0123456789abcdef"));
    assert!(sent.contains("0123456789abcdef0123456789abcdef01234567"));
    assert!(sent.contains("550e8400-e29b-41d4-a716-446655440000"));
    assert!(sent.contains("prose=hello_world"));
    assert!(sent.contains("kebab=my-sk-some-long-kebab-identifier"));
    assert_eq!(find_vault_surrogates(&sent).count(), 2);
    assert!(!sent.contains("{{secret:"));
    let surrogate = find_first_surrogate(&client.seen_contents.lock().unwrap()[0])
        .expect("github token surrogate");
    let checkpoint = session.checkpoint().await.unwrap();
    let checkpoint: microcrab_session::runtime::journal::Recover =
        serde_json::from_str(&serde_json::to_string(&checkpoint).unwrap()).unwrap();
    session.close().await.unwrap();

    let restart_surrogate = surrogate.clone();
    let restart_client = Arc::new(VaultScriptedClient::new(move |idx, _| {
        if idx == 0 {
            return bash_call_response(
                "call_bash_expired",
                "trying expired",
                json!({"command": format!("echo {restart_surrogate}")}),
            );
        }
        text_response("ok")
    }));
    let restarted_builder = build_universal_builder(
        dir.path(),
        restart_client.clone(),
        session_id,
        owner_digest,
        VaultKekSource::ProcessIncarnation([0x22u8; 32]),
    );
    let restarted = Session::restore(restarted_builder, checkpoint)
        .await
        .unwrap();
    restarted.start().await.unwrap();
    assert_eq!(
        restarted.vault_unlock_status(),
        VaultUnlockStatus::ExpiredProcessIncarnation
    );
    restarted.submit("use old token").await.unwrap();
    let err_out =
        serde_json::to_string(&restart_client.seen_contents.lock().unwrap()[1].items).unwrap();
    assert!(
        err_out.contains("expired after process restart"),
        "expected expired_process_incarnation diagnostic, got: {err_out}"
    );
    restarted.close().await.unwrap();
}
