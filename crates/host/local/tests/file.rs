//! Rooted file capability admission, limits, and cancellation.
use microcrab_host_api::{ErrorCategory, Host, ToolError};
use microcrab_host_local::{LocalHost, ResourceLimits};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio_util::sync::CancellationToken;

struct Root(PathBuf);
impl Root {
    fn new() -> Self {
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "microcrab-files-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        // Host owns a canonical root; system Temp may be reached through a Windows profile junction.
        Self(std::fs::canonicalize(path).unwrap())
    }
    fn host(&self) -> LocalHost {
        LocalHost::new(&self.0, ResourceLimits::default()).unwrap()
    }
}
impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn reads_exact_bound_and_rejects_one_byte_over() {
    let root = Root::new();
    std::fs::write(root.0.join("input.txt"), b"hello").unwrap();
    let host = root.host();
    assert_eq!(
        host.read_file("input.txt".into(), 5, CancellationToken::new())
            .await
            .unwrap(),
        b"hello"
    );
    assert_eq!(
        host.read_file(root.0.join("input.txt"), 5, CancellationToken::new())
            .await
            .unwrap(),
        b"hello"
    );
    assert!(matches!(
        host.read_file("input.txt".into(), 4, CancellationToken::new())
            .await,
        Err(ToolError::FileLimit)
    ));
    std::fs::write(root.0.join("empty.txt"), b"").unwrap();
    assert!(
        host.read_file("empty.txt".into(), 1, CancellationToken::new())
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn rejects_directory_missing_nul_and_zero_budget() {
    let root = Root::new();
    let host = root.host();
    for (path, limit) in [(".", 10), ("missing", 10), ("bad\0path", 10), (".", 0)] {
        assert!(
            host.read_file(path.into(), limit, CancellationToken::new())
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn allows_os_permitted_external_paths_and_rejects_symlinks() {
    let root = Root::new();
    let outside = Root::new();
    std::fs::write(outside.0.join("secret.txt"), b"secret").unwrap();
    let host = root.host();
    assert_eq!(
        host.read_file(outside.0.join("secret.txt"), 100, CancellationToken::new())
            .await
            .unwrap(),
        b"secret"
    );
    let relative_outside = PathBuf::from("..")
        .join(outside.0.file_name().unwrap())
        .join("secret.txt");
    assert_eq!(
        host.read_file(relative_outside, 100, CancellationToken::new())
            .await
            .unwrap(),
        b"secret"
    );
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(outside.0.join("secret.txt"), root.0.join("escape.txt"))
            .unwrap();
        assert!(matches!(
            host.read_file("escape.txt".into(), 100, CancellationToken::new())
                .await,
            Err(ToolError::Host(ref error)) if error.public_reason.as_deref() == Some("target path contains a disallowed symlink or reparse point")
        ));
    }
}

#[tokio::test]
async fn cancellation_wins_before_filesystem_admission() {
    let root = Root::new();
    let cancellation = CancellationToken::new();
    cancellation.cancel();
    assert!(matches!(
        root.host()
            .read_file("missing".into(), 100, cancellation)
            .await,
        Err(ToolError::Cancelled)
    ));
}

#[tokio::test]
async fn private_file_reads_are_binary_and_cancellable_with_os_permissions() {
    use microcrab_host_api::{OpContext, PrivateFileBuffer};
    let root = Root::new();
    let outside = Root::new();
    let host = LocalHost::new_filesystem(&root.0, ResourceLimits::default()).unwrap();
    let file = root.0.join("binary");
    let dot_microcrab = root.0.join(".microcrab/hidden");
    std::fs::create_dir_all(dot_microcrab.parent().unwrap()).unwrap();
    let external = outside.0.join("binary");
    for path in [&file, &dot_microcrab, &external] {
        std::fs::write(path, b"\xff\0\x80").unwrap();
    }
    assert!(host.supports_private_file_read());
    let ctx = OpContext::default();
    for path in [file.clone(), dot_microcrab, external] {
        let result = host
            .read_private_file(path, PrivateFileBuffer::new(3, ()), &ctx)
            .await
            .unwrap();
        assert_eq!(result.as_bytes(), b"\xff\0\x80");
    }
    ctx.cancel.cancel();
    let result = host
        .read_private_file(file, PrivateFileBuffer::new(3, ()), &ctx)
        .await;
    assert!(
        matches!(result, Err(ToolError::Host(error)) if error.category == ErrorCategory::Cancelled)
    );
}

#[tokio::test]
async fn bounded_read_cancels_under_backpressure_and_retires_the_source() {
    use microcrab_host_api::{FsApi, OpContext};
    use std::{path::Path, time::Duration};
    use tokio::io::AsyncReadExt;

    let root = Root::new();
    let host = root.host();
    std::fs::write(root.0.join("large.bin"), vec![42; 64 * 1024]).unwrap();
    let ctx = OpContext::default();
    let (mut reader, mut writer) = tokio::io::duplex(1);
    let delivery = host.read_file_into(&ctx, Path::new("large.bin"), &mut writer);
    let cancel_after_progress = async {
        let mut byte = [0];
        reader.read_exact(&mut byte).await.unwrap();
        assert_eq!(byte, [42]);
        ctx.cancel.cancel();
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(delivery, cancel_after_progress)
    })
    .await
    .unwrap();
    assert_eq!(result.unwrap_err().category, ErrorCategory::Cancelled);
    let cleanup = OpContext::default();
    tokio::time::timeout(
        Duration::from_secs(5),
        FsApi::remove(&host, &cleanup, Path::new("large.bin"), false),
    )
    .await
    .unwrap()
    .unwrap();
}

#[tokio::test]
async fn bounded_read_shares_ordinary_file_admission() {
    use microcrab_host_api::{FsApi, OpContext};

    let root = Root::new();
    let outside = Root::new();
    let host = root.host();
    let ctx = OpContext::default();
    let file = outside.0.join("binary");
    std::fs::write(&file, vec![0, 255, 42]).unwrap();
    let relative = PathBuf::from("..")
        .join(outside.0.file_name().unwrap())
        .join("binary");
    assert!(host.supports_file_read());
    for path in [file.clone(), relative] {
        let mut bytes = Vec::new();
        host.read_file_into(&ctx, &path, &mut bytes).await.unwrap();
        assert_eq!(bytes, [0, 255, 42]);
    }
    let mut bytes = Vec::new();
    assert!(host.read_file_into(&ctx, &outside.0, &mut bytes).await.is_err());
    let hard_link = outside.0.join("hard-link");
    std::fs::hard_link(&file, &hard_link).unwrap();
    assert!(host.read_file_into(&ctx, &hard_link, &mut bytes).await.is_err());
    #[cfg(unix)]
    {
        let symlink = root.0.join("symlink");
        std::os::unix::fs::symlink(&file, &symlink).unwrap();
        let result = host.read_file_into(&ctx, &symlink, &mut bytes).await;
        assert_eq!(result.unwrap_err().category, ErrorCategory::Permission);
    }
    assert!(bytes.is_empty());
}

#[cfg(windows)]
#[tokio::test]
async fn rejects_alternate_data_streams_and_device_namespace() {
    let root = Root::new();
    let host = root.host();
    for path in [r"input.txt:stream", r"\\.\NUL"] {
        assert!(matches!(
            host.read_file(path.into(), 100, CancellationToken::new())
                .await,
            Err(ToolError::InvalidRequest(_))
        ));
    }
}
