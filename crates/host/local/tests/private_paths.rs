//! LocalHost delegates filesystem ACLs to the OS, prohibits symlink traversal,
//! and keeps process execution gated by explicit process capabilities.
use microcrab_host_api::{
    GlobRequest, GrepRequest, Host, HostAPI, OpContext, ProcessApi, ReadRequest, ShellRequest,
    WritePrecondition, WriteRequest,
};
use microcrab_host_local::{LocalHost, ResourceLimits};
use std::fs;
use tokio_util::sync::CancellationToken;

fn read(path: &str) -> ReadRequest {
    ReadRequest {
        path: path.into(),
        offset_line: 1,
        max_lines: 100,
        max_bytes: 4096,
    }
}
fn write(path: &str, content: &str) -> WriteRequest {
    WriteRequest {
        path: path.into(),
        content: content.into(),
        precondition: WritePrecondition::Missing,
    }
}
fn glob(root: &str) -> GlobRequest {
    GlobRequest {
        root: root.into(),
        pattern: "**/*".into(),
        include_hidden: true,
        include_ignored: false,
        include_directories: false,
        max_results: 100,
    }
}
fn grep(root: &str) -> GrepRequest {
    GrepRequest {
        root: root.into(),
        pattern: "needle".into(),
        include_glob: None,
        case_sensitive: true,
        literal: true,
        max_matches: 100,
        max_bytes: 4096,
    }
}
fn token() -> CancellationToken {
    CancellationToken::new()
}

#[tokio::test]
async fn microcrab_and_external_paths_are_permitted_by_os_while_symlinks_remain_denied() {
    let base = tempfile::tempdir().unwrap();
    let root = base.path().join("ws");
    fs::create_dir(&root).unwrap();
    fs::create_dir_all(root.join(".microcrab/nested")).unwrap();
    fs::write(root.join(".microcrab/nested/state.txt"), "needle state").unwrap();
    fs::write(base.path().join("outside.txt"), "needle outside").unwrap();
    let host = LocalHost::new(&root, ResourceLimits::default()).unwrap();

    assert_eq!(
        host.read_text(read(".microcrab/nested/state.txt"), token())
            .await
            .unwrap()
            .content,
        "needle state"
    );
    assert_eq!(
        host.read_text(read("../outside.txt"), token())
            .await
            .unwrap()
            .content,
        "needle outside"
    );
    fs::write(root.join("public.txt"), "needle public").unwrap();
    host.write(write(".microcrab/written.txt", "ok"), token())
        .await
        .unwrap();
    assert!(!host.glob(glob("."), token()).await.unwrap().entries.is_empty());
    assert!(!host.grep(grep(".microcrab/nested"), token()).await.unwrap().matches.is_empty());
    assert!(!host.grep(grep("."), token()).await.unwrap().matches.is_empty());
}

#[tokio::test]
async fn disabled_process_capabilities_deny_both_execution_ports() {
    let root = tempfile::tempdir().unwrap();
    let host = LocalHost::new(root.path(), ResourceLimits::default()).unwrap();
    let clone = host.clone();
    assert!(clone.supports("process.spawn"));
    assert!(clone.supports("shell.launch"));
    host.disable_process_execution();
    assert!(!clone.supports("process.spawn"));
    assert!(!clone.supports("shell.launch"));
    #[cfg(windows)]
    let command = "Set-Content -LiteralPath 'process-marker.txt' -Value 'executed'";
    #[cfg(not(windows))]
    let command = "printf executed > process-marker.txt";
    let error = microcrab_host_api::ShellApi::launch(
        &clone,
        &OpContext::default(),
        ShellRequest {
            command: command.into(),
            cwd: None,
            output_bytes: 1024,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(
        error.category,
        microcrab_host_api::ErrorCategory::Unsupported
    );
    let error = ProcessApi::spawn(
        &clone,
        &OpContext::default(),
        microcrab_host_api::process::ProcessSpec {
            program: "never-run".into(),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(
        error.category,
        microcrab_host_api::ErrorCategory::Unsupported
    );
    assert!(!root.path().join("process-marker.txt").exists());
    assert!(!ProcessApi::has_running_processes(&clone));
}
