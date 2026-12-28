//! Explicit scope changes must agree across the facade and primitive ports.
use bytes::Bytes;
use microcrab_host_api::{
    CachePointRequest, DeleteRequest, FileMutation, FsApi, GlobRequest, GrepRequest,
    Host, HostAPI, MoveRequest, OpContext, ReadRequest, ToolError, WritePrecondition, WriteRequest,
    filesystem::{ListOptions, OpenOptions},
};
use microcrab_host_native::{NativeHost, ResourceLimits};
use std::{
    fs,
    path::{Path, PathBuf},
};
use tokio_util::sync::CancellationToken;

fn token() -> CancellationToken {
    CancellationToken::new()
}
fn host(root: &Path) -> NativeHost {
    NativeHost::new_filesystem(root, ResourceLimits::default()).unwrap()
}
fn read(path: PathBuf) -> ReadRequest {
    ReadRequest {
        path: path.to_string_lossy().into_owned(),
        offset_line: 1,
        max_lines: 10,
        max_bytes: 1024,
    }
}
fn write(path: PathBuf) -> WriteRequest {
    WriteRequest {
        path: path.to_string_lossy().into_owned(),
        content: "needle".into(),
        precondition: WritePrecondition::Missing,
    }
}
fn glob(root: PathBuf) -> GlobRequest {
    GlobRequest {
        root: root.to_string_lossy().into_owned(),
        pattern: "**/*".into(),
        include_hidden: true,
        include_ignored: true,
        include_directories: false,
        max_results: 100,
    }
}
fn grep(root: PathBuf) -> GrepRequest {
    GrepRequest {
        root: root.to_string_lossy().into_owned(),
        pattern: "needle".into(),
        include_glob: None,
        case_sensitive: true,
        literal: true,
        max_matches: 100,
        max_bytes: 1024,
    }
}
fn cache(path: PathBuf) -> CachePointRequest {
    CachePointRequest {
        path: path.to_string_lossy().into_owned(),
        max_bytes: 1024,
    }
}

#[tokio::test]
async fn os_governed_filesystem_allows_external_paths_and_agrees_with_constructors() {
    let fixture = tempfile::tempdir().unwrap();
    let base = fixture.path().canonicalize().unwrap();
    let root = base.join("workspace");
    let outside = base.join("outside");
    fs::create_dir(&root).unwrap();
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("source"), "needle").unwrap();
    let fs_only = host(&root);
    let full = NativeHost::new(&root, ResourceLimits::default()).unwrap();
    assert_eq!(
        fs_only.info().unwrap().description.as_deref(),
        Some(microcrab_host_api::UNRESTRICTED_FILESYSTEM_DESCRIPTION)
    );
    assert_eq!(
        fs_only.info().unwrap().description,
        full.info().unwrap().description
    );
    assert!(!fs_only.supports("process.spawn"));
    assert!(full.supports("process.spawn"));
    let ctx = OpContext::default();
    for (index, directory) in [outside.clone(), PathBuf::from("../outside")]
        .into_iter()
        .enumerate()
    {
        let source = directory.join("source");
        let destination = directory.join(format!("new-{index}"));
        assert_eq!(
            fs_only
                .read_file(source.clone(), 1024, token())
                .await
                .unwrap(),
            b"needle"
        );
        assert_eq!(
            fs_only
                .read_text(read(source.clone()), token())
                .await
                .unwrap()
                .content,
            "needle"
        );
        let identity = fs_only
            .normalize_resource(source.clone(), token())
            .await
            .unwrap();
        assert!(Path::new(&identity).is_absolute());
        assert_eq!(
            Path::new(&identity).canonicalize().unwrap(),
            outside.join("source")
        );
        let point = fs_only
            .cache_point(cache(source.clone()), token())
            .await
            .unwrap();
        assert_eq!(
            Path::new(&point.path).canonicalize().unwrap(),
            outside.join("source")
        );
        assert_eq!(point.data.unwrap(), b"needle");
        assert!(
            fs_only
                .glob(glob(directory.clone()), token())
                .await
                .unwrap()
                .entries
                .iter()
                .all(|entry| Path::new(&entry.path).is_absolute())
        );
        assert!(
            fs_only
                .grep(grep(directory.clone()), token())
                .await
                .unwrap()
                .matches
                .iter()
                .all(|entry| Path::new(&entry.path).is_absolute())
        );
        // A file root uses the same return semantics as recursive traversal.
        assert_eq!(
            fs_only
                .glob(glob(source.clone()), token())
                .await
                .unwrap()
                .entries[0]
                .path,
            outside.join("source")
        );
        FsApi::stat(&fs_only, &ctx, &source).await.unwrap();
        assert!(
            !FsApi::list(&fs_only, &ctx, &directory, ListOptions::default())
                .await
                .unwrap()
                .is_empty()
        );
        let handle = FsApi::open(
            &fs_only,
            &ctx,
            &source,
            OpenOptions {
                read: true,
                ..OpenOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(
            FsApi::read(&fs_only, &ctx, handle, 0, 1024).await.unwrap(),
            &b"needle"[..]
        );
        FsApi::close(&fs_only, &ctx, handle).await.unwrap();
        let plan = fs_only
            .preflight_mutations(
                vec![FileMutation::Write(write(destination.clone()))],
                token(),
            )
            .await
            .unwrap();
        assert!(matches!(&plan[0], FileMutation::Write(request) if Path::new(&request.path).is_absolute()));
        let created = fs_only.mutate(plan[0].clone(), token()).await.unwrap();
        let moved = directory.join(format!("moved-{index}"));
        let receipt = fs_only
            .mutate(
                FileMutation::Move(MoveRequest {
                    path: destination.to_string_lossy().into_owned(),
                    destination: moved.to_string_lossy().into_owned(),
                    expected_version: created.version.unwrap(),
                    content: "needle".into(),
                }),
                token(),
            )
            .await
            .unwrap();
        assert!(receipt.source_removed);
        fs_only
            .mutate(
                FileMutation::Delete(DeleteRequest {
                    path: moved.to_string_lossy().into_owned(),
                    expected_version: receipt.version.unwrap(),
                }),
                token(),
            )
            .await
            .unwrap();
        Host::write(
            &fs_only,
            write(directory.join(format!("text-{index}"))),
            token(),
        )
        .await
        .unwrap();
        FsApi::atomic_write(
            &fs_only,
            &ctx,
            &directory.join(format!("bytes-{index}")),
            Bytes::from_static(b"bytes"),
        )
        .await
        .unwrap();
    }
    fs::write(root.join("inside"), "needle").unwrap();
    assert_eq!(
        fs_only
            .normalize_resource("inside".into(), token())
            .await
            .unwrap(),
        "inside"
    );
    assert_eq!(
        fs_only
            .glob(glob(PathBuf::from(".")), token())
            .await
            .unwrap()
            .entries[0]
            .path,
        PathBuf::from("inside")
    );
}

#[tokio::test]
async fn microcrab_directories_follow_os_permissions_and_cancelled_writes_have_no_effect() {
    let fixture = tempfile::tempdir().unwrap();
    let base = fixture.path().canonicalize().unwrap();
    let root = base.join("workspace");
    fs::create_dir(&root).unwrap();
    let host = host(&root);
    let ctx = OpContext::default();
    for dir in [
        root.join(".microcrab"),
        root.join(".micro-crab"),
        base.join(".microcrab"),
    ] {
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("data.txt"), "ok").unwrap();
        assert_eq!(
            host.read_file(dir.join("data.txt"), 1024, token())
                .await
                .unwrap(),
            b"ok"
        );
    }
    let destination = base.join("cancelled");
    let cancelled = token();
    cancelled.cancel();
    let expired = OpContext {
        cancel: cancelled.clone(),
        ..ctx.clone()
    };
    assert!(matches!(
        Host::write(&host, write(destination.clone()), cancelled.clone()).await,
        Err(ToolError::Cancelled)
    ));
    assert!(
        FsApi::atomic_write(&host, &expired, &destination, Bytes::from_static(b"never"))
            .await
            .is_err()
    );
    assert!(
        host.mutate(FileMutation::Write(write(destination.clone())), cancelled)
            .await
            .is_err()
    );
    assert!(!destination.exists());
    assert!(!fs::read_dir(&base).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".microcrab-write-")
    }));
}

#[tokio::test]
async fn unrestricted_rejects_devices_ads_links_and_hardlinks() {
    let fixture = tempfile::tempdir().unwrap();
    let base = fixture.path().canonicalize().unwrap();
    let root = base.join("workspace");
    let outside = base.join("outside");
    fs::create_dir(&root).unwrap();
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("file"), "needle").unwrap();
    let host = host(&root);
    for name in [
        "NUL",
        "con.txt",
        "COM1",
        "file:stream",
        "trailing.",
        "NUL/../outside/file",
        "C:relative",
        r"\\.\PhysicalDrive0",
    ] {
        assert!(
            host.read_file(PathBuf::from(name), 1024, token())
                .await
                .is_err(),
            "{name}"
        );
    }
    fs::hard_link(outside.join("file"), outside.join("hard")).unwrap();
    assert!(
        host.read_file(outside.join("hard"), 1024, token())
            .await
            .is_err()
    );
    fs::remove_file(outside.join("hard")).unwrap();
    let link = base.join("link");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    #[cfg(windows)]
    assert!(
        std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&link)
            .arg(&outside)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        host.read_file(link.join("file"), 1024, token())
            .await
            .is_err()
    );
    // PathBuf::join on a Windows verbatim base can eliminate link/.. before
    // Host sees it. Send a relative path and prove both segments survive.
    let request = PathBuf::from("../link/../outside/file");
    assert_eq!(
        request.components().collect::<Vec<_>>(),
        vec![
            std::path::Component::ParentDir,
            std::path::Component::Normal(std::ffi::OsStr::new("link")),
            std::path::Component::ParentDir,
            std::path::Component::Normal(std::ffi::OsStr::new("outside")),
            std::path::Component::Normal(std::ffi::OsStr::new("file")),
        ]
    );
    let error = host.read_file(request, 1024, token()).await.unwrap_err();
    assert_eq!(
        error.public_reason(),
        Some("target path contains a disallowed symlink or reparse point")
    );
    assert!(
        FsApi::stat(&host, &OpContext::default(), &link.join("file"))
            .await
            .is_err()
    );
}
