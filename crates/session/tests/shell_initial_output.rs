//! Initial shell output must fit the tool budget without losing retained bytes.
use crate::execution_fixture;
use execution_fixture::{Fixture, channel, id};
use microcrab_host_native::{NativeHost, ResourceLimits};
use microcrab_session::{
    Limits,
    runtime::execution::{ExecutionId, ExecutionStatus, OutputPage},
};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

fn large_output() -> &'static str {
    #[cfg(windows)]
    {
        "$text = ([string][char]1 + [string][char]0x4e2d + \"`n\") * 6000; [Console]::Out.Write($text); [Console]::Error.Write('tail'); exit 7"
    }
    #[cfg(unix)]
    {
        "i=0; while [ \"$i\" -lt 6000 ]; do printf '\\001\\344\\270\\255\\n'; i=$((i+1)); done; printf 'tail' >&2; exit 7"
    }
}

#[tokio::test]
async fn quick_large_terminal_output_yields_bounded_receipt_and_retains_complete_capture() {
    let root = tempfile::tempdir().unwrap();
    let host = Arc::new(NativeHost::new(root.path(), ResourceLimits::default()).unwrap());
    let maximum = 1024;
    let fixture = Fixture::new(
        "large-quick-output",
        host,
        Limits {
            max_tool_output_bytes: maximum,
            output_buffer_bytes: 65536,
            ..Limits::default()
        },
    );
    let receipt = tokio::time::timeout(
        Duration::from_secs(20),
        fixture.start(large_output(), 60000),
    )
    .await
    .expect("tool-owned observation window must settle")
    .unwrap();
    assert!(serde_json::to_vec(&receipt).unwrap().len() <= maximum);
    assert_eq!(
        receipt["status"], "succeeded",
        "Host exit status is not a tool-reported failure"
    );
    assert!(receipt.get("pid").is_none() && receipt.get("job_id").is_none());
    assert!(
        receipt["initial"]["next_cursor"].as_u64().unwrap()
            < receipt["initial"]["end_cursor"].as_u64().unwrap()
    );
    let initial: OutputPage = serde_json::from_value(receipt["initial"].clone()).unwrap();
    let expected = "\u{1}中\n".repeat(6000);
    let prefix = channel(&initial, "stdout");
    assert!(!prefix.is_empty() && prefix.len() < expected.len());
    assert!(expected.starts_with(&prefix));
    let read = fixture.read(id(&receipt), 0, 256 * 1024).unwrap();
    let second = fixture.read(id(&receipt), 0, 256 * 1024).unwrap();
    assert_eq!(
        serde_json::to_value(&read).unwrap(),
        serde_json::to_value(second).unwrap()
    );
    assert_eq!(channel(&read, "stdout"), expected);
    assert_eq!(channel(&read, "stderr"), "tail");
    assert!(read.closed && read.start_cursor == 0);
    let drained = fixture
        .session
        .executions()
        .read(fixture.id(id(&receipt)).unwrap(), 0, 256 * 1024)
        .unwrap();
    assert_eq!(channel(&drained, "stdout"), expected);
    assert_eq!(channel(&drained, "stderr"), "tail");
    fixture.close().await.unwrap();
}

#[tokio::test]
async fn stdin_held_process_survives_observation_and_has_no_execution_deadline() {
    let root = tempfile::tempdir().unwrap();
    let host = Arc::new(NativeHost::new(root.path(), ResourceLimits::default()).unwrap());
    let fixture = Fixture::new(
        "no-execution-deadline",
        host,
        Limits {
            ..Limits::default()
        },
    );
    let command = if cfg!(windows) {
        "$null = [Console]::ReadLine()"
    } else {
        "IFS= read -r line"
    };
    let receipt = fixture.start(command, 25).await.unwrap();
    assert_eq!(receipt["status"], "running");
    assert!(receipt.get("pid").is_none());
    tokio::time::sleep(Duration::from_millis(75)).await;
    assert_eq!(
        fixture
            .action(id(&receipt), "status", json!({}))
            .await
            .unwrap()["status"],
        "running"
    );
    fixture.close().await.unwrap();
}

#[cfg(feature = "wasm")]
mod maintained_guests {
    use super::*;
    use async_trait::async_trait;
    use microcrab_auditor::{Auditor, VariableView};
    use microcrab_protocol::{Response, ToolCall};
    use microcrab_session::{
        Client, Session,
        context::{Content, ContentItem},
        policy::{Action, Matcher, Permission, PermissionConfig},
        runtime::{
            Runtime, ToolRegistration,
            tool::AllowTools,
            wasm::{WasmAgent, WasmLimits},
        },
    };
    use std::sync::Mutex;

    struct Model(Mutex<Option<ToolCall>>);
    #[async_trait]
    impl Client for Model {
        async fn complete(
            &self,
            _: &Content,
            _: &dyn Auditor,
            _: &dyn VariableView,
            _: CancellationToken,
        ) -> Result<Response, microcrab_generate_transport::Error> {
            Ok(Response {
                provider_metadata: None,
                content: "done".into(),
                tool_calls: self.0.lock().unwrap().take().into_iter().collect(),
                usage: Default::default(),
            })
        }
    }

    async fn retained_terminal_guest_receipt(environment: &str) {
        let bytes = std::fs::read(
            std::env::var_os(environment).expect("set current maintained guest component path"),
        )
        .unwrap();
        let root = tempfile::tempdir().unwrap();
        let host = Arc::new(NativeHost::new(root.path(), ResourceLimits::default()).unwrap());
        let agent = if environment == "MICROCRAB_CODING_WASM" {
            WasmAgent::load_selected(
                &bytes,
                WasmLimits::default(),
                host.clone(),
                "coding",
                "build",
            )
            .unwrap()
        } else {
            WasmAgent::load(&bytes, WasmLimits::default(), host.clone()).unwrap()
        };
        let shell = if cfg!(windows) { "pwsh" } else { "bash" };
        let runtime = Runtime::new(
            agent
                .tools()
                .into_iter()
                .map(ToolRegistration::Wasm)
                .collect(),
            Arc::new(AllowTools::new([shell])),
        )
        .unwrap()
        .with_agent_binding(agent.lifecycle())
        .unwrap();
        let maximum = 1024;
        let session = Session::builder(
            Model(Mutex::new(Some(ToolCall {
                provider_metadata: None,
                id: "guest-retained-terminal".into(),
                name: shell.into(),
                arguments: json!({"command":large_output(),"yield_ms":60000}),
            }))),
            runtime,
        )
        .session_id("guest-terminal-output")
        .host(host)
        .agent(agent.agents()[0].clone())
        .permissions(PermissionConfig {
            overrides: vec![Permission {
                agent: None,
                mode: None,
                tool: Some(Matcher::Exact(shell.into())),
                args: vec![],
                action: Action::Allow,
            }],
            ..PermissionConfig::default()
        })
        .limits(Limits {
            max_tool_output_bytes: maximum,
            output_buffer_bytes: 65536,
            ..Limits::default()
        })
        .build()
        .unwrap();
        session
            .select_mode(if environment == "MICROCRAB_CODING_WASM" {
                "build"
            } else {
                "execute"
            })
            .await
            .unwrap();
        let outcome = tokio::time::timeout(
            Duration::from_secs(20),
            session.submit("return the real retained terminal guest receipt"),
        )
        .await;
        let messages = session.messages();
        let receipt = messages.iter().find_map(|item| match item {
            ContentItem::Tool {
                call_id, content, ..
            } if call_id == "guest-retained-terminal" => serde_json::from_str::<Value>(content)
                .ok()
                .map(|value| (content.len(), value)),
            _ => None,
        });
        let inspection = receipt
            .as_ref()
            .and_then(|(_, value)| value["execution_id"].as_u64())
            .map(|id| {
                let id = ExecutionId(id);
                let row = session.executions().get(id).unwrap();
                let read = session.read_execution_output(id, 0, 256 * 1024).unwrap();
                let again = session.read_execution_output(id, 0, 256 * 1024).unwrap();
                (row, read, again)
            });
        session.close().await.unwrap();
        outcome
            .expect("maintained guest must settle its terminal receipt")
            .unwrap();
        assert!(!session.executions().has_pending());
        let (bytes, receipt) = receipt.expect("maintained guest returns a typed Buffered receipt");
        assert!(
            bytes <= maximum,
            "escaped initial output is bounded by the tool budget"
        );
        assert_eq!(receipt["status"], "failed");
        assert!(receipt.get("pid").is_none() && receipt.get("job_id").is_none());
        assert_eq!(receipt["session_id"], "guest-terminal-output");
        assert!(
            receipt["initial"]["next_cursor"].as_u64().unwrap()
                < receipt["initial"]["end_cursor"].as_u64().unwrap()
        );
        let initial: OutputPage = serde_json::from_value(receipt["initial"].clone()).unwrap();
        let expected = "\u{1}中\n".repeat(6000);
        let prefix = channel(&initial, "stdout");
        assert!(!prefix.is_empty() && expected.starts_with(&prefix));
        let (row, read, again) = inspection.expect("canonical execution remains inspectable");
        assert_eq!(row.status, ExecutionStatus::Failed);
        assert!(
            row.failure.is_some(),
            "guest explicitly reports its process failure"
        );
        assert_eq!(
            serde_json::to_value(&read).unwrap(),
            serde_json::to_value(again).unwrap()
        );
        assert_eq!(channel(&read, "stdout"), expected);
        assert_eq!(channel(&read, "stderr"), "tail");
        assert!(read.start_cursor == 0 && read.closed);
    }

    #[tokio::test]
    #[ignore = "parent gate sets current MICROCRAB_UNIVERSAL_WASM component path"]
    async fn maintained_universal_private_shell_retains_binary_without_initial_or_public_page() {
        let artifact =
            std::fs::read(std::env::var_os("MICROCRAB_UNIVERSAL_WASM").unwrap()).unwrap();
        let root = tempfile::tempdir().unwrap();
        let host = Arc::new(NativeHost::new(root.path(), ResourceLimits::default()).unwrap());
        let agent = WasmAgent::load(&artifact, WasmLimits::default(), host.clone()).unwrap();
        let shell = if cfg!(windows) { "pwsh" } else { "bash" };
        let command = if cfg!(windows) {
            "[Console]::OpenStandardOutput().Write([byte[]](255,0,254,128),0,4); [Console]::Error.Write('PRIVATE_STDERR_SENTINEL')"
        } else {
            "printf '\\377\\000\\376\\200'; printf 'PRIVATE_STDERR_SENTINEL' >&2"
        };
        assert!(agent.agents()[0].tools[0].parameters["properties"]["capture"].is_object());
        let runtime = Runtime::new(
            agent
                .tools()
                .into_iter()
                .map(ToolRegistration::Wasm)
                .collect(),
            Arc::new(AllowTools::new([shell])),
        )
        .unwrap()
        .with_agent_binding(agent.lifecycle())
        .unwrap();
        let session = Session::builder(Model(Mutex::new(Some(ToolCall {
            provider_metadata: None,
            id: "private-shell".into(),
            name: shell.into(),
            arguments: json!({"command":command,"capture":"private","media_type":"application/octet-stream"}),
        }))), runtime)
            .host(host)
            .agent(agent.agents()[0].clone())
            .permissions(PermissionConfig {
                overrides: vec![Permission { tool: Some(Matcher::Exact(shell.into())), agent: None, mode: None, args: vec![], action: Action::Allow }],
                ..PermissionConfig::default()
            })
            .build().unwrap();
        session.select_mode("execute").await.unwrap();
        tokio::time::timeout(
            Duration::from_secs(15),
            session.submit("capture bytes privately"),
        )
        .await
        .unwrap()
        .unwrap();
        let receipt = session
            .messages()
            .iter()
            .find_map(|item| match item {
                ContentItem::Tool {
                    call_id, content, ..
                } if call_id == "private-shell" => {
                    Some(serde_json::from_str::<Value>(content).unwrap())
                }
                _ => None,
            })
            .expect("private shell returned a receipt");
        assert!(receipt.get("initial").is_none());
        assert!(receipt.get("pid").is_none());
        assert!(!receipt.to_string().contains("PRIVATE_STDERR_SENTINEL"));
        let id = ExecutionId(receipt["execution_id"].as_u64().unwrap());
        tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                let row = session.executions().get(id).unwrap();
                if !row.status.is_pending() {
                    assert_eq!(row.status, ExecutionStatus::Succeeded);
                    assert!(!row.capabilities.input);
                    let capture = row.output.unwrap().private_stdout.unwrap();
                    assert_eq!(capture.channel, "stdout");
                    assert_eq!(capture.media_type, "application/octet-stream");
                    assert_eq!(capture.end_cursor, 4);
                    assert!(capture.available && capture.closed && !capture.truncated);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(
            session
                .read_execution_output(id, 0, 1024)
                .unwrap()
                .chunks
                .is_empty()
        );
        session
            .executions()
            .release(id, CancellationToken::new())
            .await
            .unwrap();
        assert!(
            !session
                .executions()
                .get(id)
                .unwrap()
                .output
                .unwrap()
                .private_stdout
                .unwrap()
                .available
        );
        session.close().await.unwrap();
    }

    #[tokio::test]
    #[ignore = "parent gate sets current MICROCRAB_UNIVERSAL_WASM component path"]
    async fn maintained_universal_guest_preserves_retained_terminal_receipt_fields() {
        retained_terminal_guest_receipt("MICROCRAB_UNIVERSAL_WASM").await;
    }

    #[tokio::test]
    #[ignore = "parent gate sets current MICROCRAB_CODING_WASM component path"]
    async fn maintained_coding_guest_preserves_retained_terminal_receipt_fields() {
        retained_terminal_guest_receipt("MICROCRAB_CODING_WASM").await;
    }

    #[tokio::test]
    #[ignore = "parent gate sets current MICROCRAB_UNIVERSAL_WASM component path"]
    async fn maintained_universal_inline_json_and_interactive_job_and_cancel_reuses_instance() {
        verify_maintained_inline_json_and_job_lifecycle(
            "MICROCRAB_UNIVERSAL_WASM",
            "execute",
            "universal-full-lifecycle",
        )
        .await;
    }

    #[tokio::test]
    #[ignore = "parent gate sets current MICROCRAB_CODING_WASM component path"]
    async fn maintained_coding_inline_json_and_interactive_job_and_cancel_reuses_instance() {
        verify_maintained_inline_json_and_job_lifecycle(
            "MICROCRAB_CODING_WASM",
            "build",
            "coding-full-lifecycle",
        )
        .await;
    }

    async fn verify_maintained_inline_json_and_job_lifecycle(
        environment: &str,
        mode: &str,
        session_id: &str,
    ) {
        use microcrab_session::runtime::BuiltinTool;
        use std::collections::VecDeque;

        struct QueueModel(Mutex<VecDeque<ToolCall>>);
        #[async_trait]
        impl Client for QueueModel {
            async fn complete(
                &self,
                _: &Content,
                _: &dyn Auditor,
                _: &dyn VariableView,
                _: CancellationToken,
            ) -> Result<Response, microcrab_generate_transport::Error> {
                Ok(Response {
                    provider_metadata: None,
                    content: "done".into(),
                    tool_calls: self.0.lock().unwrap().pop_front().into_iter().collect(),
                    usage: Default::default(),
                })
            }
        }

        let bytes = std::fs::read(
            std::env::var_os(environment)
                .unwrap_or_else(|| panic!("set current {environment} component path")),
        )
        .unwrap();
        let root = tempfile::tempdir().unwrap();
        let host = Arc::new(NativeHost::new(root.path(), ResourceLimits::default()).unwrap());
        let agent = if environment == "MICROCRAB_CODING_WASM" {
            WasmAgent::load_selected(&bytes, WasmLimits::default(), host.clone(), "coding", mode)
                .unwrap()
        } else {
            WasmAgent::load(&bytes, WasmLimits::default(), host.clone()).unwrap()
        };
        let shell = if cfg!(windows) { "pwsh" } else { "bash" };
        let mut registrations: Vec<_> = agent
            .tools()
            .into_iter()
            .map(ToolRegistration::Wasm)
            .collect();
        registrations.push(ToolRegistration::Builtin(BuiltinTool::Job));
        let runtime = Runtime::new(registrations, Arc::new(AllowTools::new([shell, "job"])))
            .unwrap()
            .with_agent_binding(agent.lifecycle())
            .unwrap();
        let queue = Arc::new(QueueModel(Mutex::new(VecDeque::new())));
        let session = Session::builder_arc(queue.clone(), runtime)
            .session_id(session_id)
            .host(host)
            .agent(agent.agents()[0].clone())
            .permissions(PermissionConfig {
                overrides: vec![
                    Permission {
                        agent: None,
                        mode: None,
                        tool: Some(Matcher::Exact(shell.into())),
                        args: vec![],
                        action: Action::Allow,
                    },
                    Permission {
                        agent: None,
                        mode: None,
                        tool: Some(Matcher::Exact("job".into())),
                        args: vec![],
                        action: Action::Allow,
                    },
                ],
                ..PermissionConfig::default()
            })
            .build()
            .unwrap();
        session.select_mode(mode).await.unwrap();

        let run_call = |call: ToolCall, prompt: &'static str| {
            let queue = queue.clone();
            let session = &session;
            let cid = call.id.clone();
            async move {
                // Terminal and lifecycle notices can start an autonomous turn
                // after a job write or cancel. Let it finish before exposing
                // the next scripted tool call to this current-thread runtime.
                tokio::time::timeout(Duration::from_secs(15), async {
                    let mut activity = session.subscribe_activity();
                    {
                        let idle = activity
                            .wait_for(|state| state.paused || (!state.active && !state.inbox_ready))
                            .await
                            .expect("session activity must remain available");
                        assert!(!idle.paused, "unexpected pause before {cid}: {idle:?}");
                    }
                    queue.0.lock().unwrap().push_back(call);
                    session.submit(prompt).await
                })
                .await
                .unwrap_or_else(|_| panic!("tool call {cid} must settle"))
                .unwrap_or_else(|error| panic!("tool call {cid} failed: {error}"));
                session
                    .messages()
                    .into_iter()
                    .rev()
                    .find_map(|item| match item {
                        ContentItem::Tool {
                            call_id, content, ..
                        } if call_id == cid => Some(content),
                        _ => None,
                    })
                    .expect("missing tool result in session messages")
            }
        };

        // 1. Short command (<= 64 bytes) returns inline Final JSON without creating an execution job.
        let short_cmd = if cfg!(windows) {
            "[Console]::Out.Write('short_ok'); [Console]::Error.Write('e')"
        } else {
            "printf 'short_ok'; printf 'e' >&2"
        };
        let short_out = run_call(
            ToolCall {
                provider_metadata: None,
                id: "short-inline".into(),
                name: shell.into(),
                arguments: json!({"command": short_cmd, "yield_ms": 5000}),
            },
            "run short",
        )
        .await;
        let short_json: Value = serde_json::from_str(&short_out).unwrap();
        assert_eq!(short_json["stdout"], "short_ok");
        assert_eq!(short_json["stderr"], "e");
        assert_eq!(short_json["exit_code"], 0);
        assert!(short_json.get("execution_id").is_none());

        // Checkpoint after turn 1 for ordinary conversation Undo/Redo test below.
        let snap_after_short = session.checkpoint_navigation().await.unwrap();

        // 2. Interactive ProcessJob driven through Job status / write / wait / read / release.
        let interactive_cmd = if cfg!(windows) {
            "$line = [Console]::ReadLine(); [Console]::Out.Write(\"GOT:$line\")"
        } else {
            "IFS= read -r line; printf 'GOT:%s' \"$line\""
        };
        let job_out = run_call(
            ToolCall {
                provider_metadata: None,
                id: "interactive-start".into(),
                name: shell.into(),
                arguments: json!({"command": interactive_cmd, "yield_ms": 25}),
            },
            "start interactive",
        )
        .await;
        let receipt: Value = serde_json::from_str(&job_out).unwrap();
        assert_eq!(receipt["status"], "running");
        let job_handle = receipt["id"].as_str().unwrap().to_owned();

        let status_out = run_call(
            ToolCall {
                provider_metadata: None,
                id: "interactive-status".into(),
                name: "job".into(),
                arguments: json!({"id": job_handle, "action": "status"}),
            },
            "check status",
        )
        .await;
        assert_eq!(
            serde_json::from_str::<Value>(&status_out).unwrap()["status"],
            "running"
        );

        let _ = run_call(
            ToolCall {
                provider_metadata: None,
                id: "interactive-write".into(),
                name: "job".into(),
                arguments: json!({
                    "id": job_handle,
                    "action": "write",
                    "args": {"data": "hello_job\n", "eof": true}
                }),
            },
            "write stdin",
        )
        .await;

        let mut wait_revision: Option<u64> = None;
        let waited = loop {
            let mut wait_args = json!({"id": job_handle, "action": "wait"});
            if let Some(rev) = wait_revision {
                wait_args["args"] = json!({"revision": rev});
            }
            let wait_out = run_call(
                ToolCall {
                    provider_metadata: None,
                    id: format!("interactive-wait-{}", wait_revision.unwrap_or(0)),
                    name: "job".into(),
                    arguments: wait_args,
                },
                "wait interactive",
            )
            .await;
            let waited: Value = serde_json::from_str(&wait_out).unwrap();
            if waited["execution"]["status"] != "running" {
                break waited;
            }
            wait_revision = waited["revision"].as_u64();
            assert!(
                wait_revision.is_some(),
                "expected revision while running: {waited}"
            );
        };
        assert_eq!(waited["execution"]["status"], "succeeded");

        let read_out = run_call(
            ToolCall {
                provider_metadata: None,
                id: "interactive-read".into(),
                name: "job".into(),
                arguments: json!({"id": job_handle, "action": "read"}),
            },
            "read output",
        )
        .await;
        let read_page: OutputPage = serde_json::from_str(&read_out).unwrap();
        assert_eq!(channel(&read_page, "stdout"), "GOT:hello_job");

        let rel_out = run_call(
            ToolCall {
                provider_metadata: None,
                id: "interactive-release".into(),
                name: "job".into(),
                arguments: json!({"id": job_handle, "action": "release"}),
            },
            "release job",
        )
        .await;
        assert_eq!(
            serde_json::from_str::<Value>(&rel_out).unwrap()["output_availability"],
            "released"
        );

        // 3. Mid-job cancellation of ProcessJob leaves the retained guest instance reusable.
        let sleep_cmd = if cfg!(windows) {
            "Start-Sleep -Seconds 30"
        } else {
            "sleep 30"
        };
        let sleep_out = run_call(
            ToolCall {
                provider_metadata: None,
                id: "cancel-start".into(),
                name: shell.into(),
                arguments: json!({"command": sleep_cmd, "yield_ms": 25}),
            },
            "start sleep",
        )
        .await;
        let sleep_receipt: Value = serde_json::from_str(&sleep_out).unwrap();
        let sleep_handle = sleep_receipt["id"].as_str().unwrap().to_owned();
        let _ = run_call(
            ToolCall {
                provider_metadata: None,
                id: "cancel-job".into(),
                name: "job".into(),
                arguments: json!({"id": sleep_handle, "action": "cancel"}),
            },
            "cancel job",
        )
        .await;
        let sleep_id = ExecutionId(sleep_receipt["execution_id"].as_u64().unwrap());
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if !session
                    .executions()
                    .get(sleep_id)
                    .unwrap()
                    .status
                    .is_pending()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let rel_cancel_out = run_call(
            ToolCall {
                provider_metadata: None,
                id: "release-cancelled".into(),
                name: "job".into(),
                arguments: json!({"id": sleep_handle, "action": "release"}),
            },
            "release cancelled job",
        )
        .await;
        assert_eq!(
            serde_json::from_str::<Value>(&rel_cancel_out).unwrap()["output_availability"],
            "released"
        );

        // Next same-epoch call must succeed cleanly on the retained instance.
        let after_cmd = if cfg!(windows) {
            "[Console]::Out.Write('after_cancel_ok')"
        } else {
            "printf 'after_cancel_ok'"
        };
        let after_out = run_call(
            ToolCall {
                provider_metadata: None,
                id: "after-cancel".into(),
                name: shell.into(),
                arguments: json!({"command": after_cmd, "yield_ms": 5000}),
            },
            "run after cancel",
        )
        .await;
        let after_json: Value = serde_json::from_str(&after_out).unwrap();
        assert_eq!(after_json["stdout"], "after_cancel_ok");

        // 4. Ordinary conversation Undo/Redo on Universal Session.
        let snap_after_cancel = session.checkpoint_navigation().await.unwrap();
        let full_count = session.messages().len();
        session.recover(snap_after_short).await.unwrap();
        assert!(session.messages().len() < full_count);
        session.recover(snap_after_cancel).await.unwrap();
        assert_eq!(session.messages().len(), full_count);

        session.close().await.unwrap();
    }
}
