use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
fn png() -> Vec<u8> {
    let mut data = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
    data.extend_from_slice(&1u32.to_be_bytes());
    data.extend_from_slice(&1u32.to_be_bytes());
    data.extend_from_slice(&[8, 2, 0, 0, 0, 0, 0, 0, 0]);
    data
}
fn output(data: Vec<u8>, count: usize, content: &str) -> ToolOutput {
    ToolOutput::Final(FinalOutput {
        content: content.into(),
        failure: None,
        attachments: (0..count)
            .map(|_| MediaAttachment {
                attachment_type: microcrab_protocol::AttachmentType::Image,
                media_type: "image/png".into(),
                data: data.clone(),
            })
            .collect(),
    })
}
#[tokio::test]
async fn native_media_has_no_registration_byte_gate_and_does_not_enter_inspection_bytes() {
    let owner = ExecutionRegistry::new(Limits {
        max_tool_output_bytes: 8,
        max_tool_image_bytes: 64,
        ..Limits::default()
    });
    let mut image = png();
    image.resize(131_634, 0);
    let emitted = image.clone();
    let mut handle = owner
        .start(row("image"), CancellationToken::new(), |_| async move {
            Ok(output(emitted, 1, "caption"))
        })
        .unwrap();
    handle.activate().unwrap();
    let (result, cleanup_unacknowledged) = handle.wait_output().await;
    assert_eq!(cleanup_unacknowledged, Some(false));
    let result = result.unwrap();
    assert_eq!(result.content, "caption");
    assert_eq!(result.attachments[0].data, image);
    let rows = owner.recovery_snapshot();
    let projected: serde_json::Value =
        serde_json::from_str(rows[0].result.as_deref().unwrap()).unwrap();
    assert_eq!(projected["images"][0]["width"], 1);
    assert_eq!(projected["images"][0]["byte_len"], image.len());
    assert!(projected["images"][0].get("data").is_none());
    assert!(
        handle
            .wait()
            .await
            .unwrap_err()
            .to_string()
            .contains("typed Session admission")
    );
    handle.detach();
    owner.close().await.unwrap();
}
#[tokio::test]
async fn rejects_invalid_media_and_preserves_valid_long_text() {
    for (data, text, valid) in [
        (vec![1, 2, 3], "ok", false),
        (png(), "complete tool output", true),
    ] {
        let owner = ExecutionRegistry::new(Limits {
            max_tool_output_bytes: 8,
            max_tool_image_bytes: 64,
            ..Limits::default()
        });
        let mut handle = owner
            .start(row("image"), CancellationToken::new(), move |_| async move {
                Ok(output(data, 1, text))
            })
            .unwrap();
        handle.activate().unwrap();
        let (result, cleanup_unacknowledged) = handle.wait_output().await;
        assert_eq!(cleanup_unacknowledged, Some(false));
        if valid {
            assert_eq!(result.unwrap().content, text);
            assert_eq!(owner.snapshot()[0].status, ExecutionStatus::Succeeded);
        } else {
            assert!(result.is_err());
            assert_ne!(owner.snapshot()[0].status, ExecutionStatus::Succeeded);
        }
        handle.detach();
        owner.close().await.unwrap();
    }
}
#[tokio::test]
async fn subordinate_owner_capacity_rejects_before_resource_effects() {
    let owner = ExecutionRegistry::new(Limits::default());
    let effects = Arc::new(AtomicUsize::new(0));
    let calls = effects.clone();
    let mut handle = owner
        .start(
            row("cleanup"),
            CancellationToken::new(),
            move |progress| async move {
                for _ in 0..9 {
                    progress.retain_cleanup(Arc::new(Cleanup {
                        calls: AtomicUsize::new(0),
                        fail_first: false,
                    }))?;
                }
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(ToolOutput::text("done"))
            },
        )
        .unwrap();
    handle.activate().unwrap();
    assert!(matches!(handle.wait().await, Err(Error::Limit(_))));
    assert_eq!(effects.load(Ordering::SeqCst), 0);
    handle.detach();
    owner.close().await.unwrap();
}

struct GateCleanup {
    entered: tokio::sync::Notify,
    acknowledged: tokio::sync::Notify,
}
#[async_trait::async_trait]
impl ExecutionController for GateCleanup {
    async fn cancel(&self, _: CancellationToken) -> Result<(), Error> {
        Ok(())
    }
    async fn release(&self, _: CancellationToken) -> Result<(), Error> {
        self.entered.notify_one();
        self.acknowledged.notified().await;
        Ok(())
    }
}
#[tokio::test]
async fn final_success_waits_for_subordinate_cleanup_acknowledgment() {
    let owner = ExecutionRegistry::new(Limits::default());
    let cleanup = Arc::new(GateCleanup {
        entered: tokio::sync::Notify::new(),
        acknowledged: tokio::sync::Notify::new(),
    });
    let retained = cleanup.clone();
    let mut handle = owner
        .start(
            row("cleanup"),
            CancellationToken::new(),
            move |progress| async move {
                progress.retain_cleanup(retained)?;
                Ok(ToolOutput::text("done"))
            },
        )
        .unwrap();
    handle.activate().unwrap();
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        cleanup.entered.notified(),
    )
    .await
    .unwrap();
    assert!(owner.snapshot()[0].status.is_pending());
    cleanup.acknowledged.notify_one();
    assert_eq!(handle.wait().await.unwrap(), "done");
    assert_eq!(owner.snapshot()[0].status, ExecutionStatus::Succeeded);
    handle.detach();
    owner.close().await.unwrap();
}

struct Cleanup {
    calls: AtomicUsize,
    fail_first: bool,
}
#[async_trait::async_trait]
impl ExecutionController for Cleanup {
    async fn cancel(&self, _: CancellationToken) -> Result<(), Error> {
        Ok(())
    }
    async fn release(&self, _: CancellationToken) -> Result<(), Error> {
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 && self.fail_first {
            Err(Error::lifecycle("cleanup receipt not acknowledged"))
        } else {
            Ok(())
        }
    }
}
#[tokio::test]
async fn subordinate_cleanup_retains_failed_owner_and_retries_only_unacknowledged_members() {
    let owner = ExecutionRegistry::new(Limits::default());
    let okay = Arc::new(Cleanup {
        calls: AtomicUsize::new(0),
        fail_first: false,
    });
    let flaky = Arc::new(Cleanup {
        calls: AtomicUsize::new(0),
        fail_first: true,
    });
    let good = okay.clone();
    let bad = flaky.clone();
    let mut handle = owner
        .start(
            row("cleanup"),
            CancellationToken::new(),
            move |progress| async move {
                progress.retain_cleanup(good.clone())?;
                progress.retain_cleanup(good)?;
                progress.retain_cleanup(bad)?;
                Ok(ToolOutput::text("done"))
            },
        )
        .unwrap();
    handle.activate().unwrap();
    assert!(handle.wait().await.is_err());
    assert_eq!(owner.snapshot()[0].status, ExecutionStatus::Interrupted);
    assert_eq!(okay.calls.load(Ordering::SeqCst), 1);
    assert_eq!(flaky.calls.load(Ordering::SeqCst), 1);
    owner
        .release(handle.id, CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(okay.calls.load(Ordering::SeqCst), 1);
    assert_eq!(flaky.calls.load(Ordering::SeqCst), 2);
    handle.detach();
    owner.close().await.unwrap();
}
#[tokio::test]
async fn initial_cleanup_failure_survives_explicit_retry_and_unrelated_tool_error() {
    let owner = ExecutionRegistry::new(Limits::default());
    let cleanup = Arc::new(Cleanup { calls: AtomicUsize::new(0), fail_first: true });
    let retained = cleanup.clone();
    let worker_owner = owner.clone();
    let mut handle = owner
        .start(row("cleanup"), CancellationToken::new(), move |progress| async move {
            progress.retain_cleanup(retained)?;
            let id = progress.execution_id();
            assert!(worker_owner.cleanup_controller(id).await.is_err());
            worker_owner.release(id, CancellationToken::new()).await?;
            Err(Error::tool("adapter returned a different error"))
        })
        .unwrap();
    handle.activate().unwrap();
    let (result, cleanup_unacknowledged) = handle.wait_output().await;
    assert!(matches!(result, Err(Error::Tool(_))));
    assert_eq!(cleanup_unacknowledged, Some(true));
    assert_eq!(owner.get(handle.id).unwrap().status, ExecutionStatus::Interrupted);
    assert_eq!(cleanup.calls.load(Ordering::SeqCst), 2);
    handle.detach();
    owner.close().await.unwrap();
}

#[test]
fn historical_empty_final_attachments_retain_exact_bytes() {
    let bytes = br#"{"content":"old","failure":null}"#;
    let output: FinalOutput = serde_json::from_slice(bytes).unwrap();
    assert!(output.attachments.is_empty());
    assert_eq!(serde_json::to_vec(&output).unwrap(), bytes);
}
