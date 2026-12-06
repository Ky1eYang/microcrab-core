//! Primitive acceptance boundaries independent of an installed shell or network.
use bytes::Bytes;
use microcrab_host_api::{
    ErrorCategory, FsApi, HandleId, Host, HostAPI, NetApi, NetPolicy, NetRule, OpContext,
    ProcessApi, ShellApi, ShellRequest, ToolError, WritePrecondition, WriteRequest,
    filesystem::{FileHandle, FileKind, ListOptions, OpenOptions},
    process::ProcessSpec,
};
use microcrab_host_local::{LocalHost, ResourceLimits};
use std::{
    net::SocketAddr,
    path::Path,
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

fn context() -> OpContext {
    OpContext {
        principal: "test-owner".into(),
        ..OpContext::default()
    }
}
fn read_options() -> OpenOptions {
    OpenOptions {
        read: true,
        ..OpenOptions::default()
    }
}
fn host(root: &Path) -> LocalHost {
    LocalHost::new_filesystem(root, ResourceLimits::default()).unwrap()
}
fn category<T>(result: Result<T, microcrab_host_api::HostError>, expected: ErrorCategory) {
    match result {
        Ok(_) => panic!("expected {expected:?}"),
        Err(error) => assert_eq!(error.category, expected, "{error}"),
    }
}

#[tokio::test]
async fn filesystem_only_host_reports_precise_support_and_keeps_other_ports_unsupported() {
    let root = tempfile::tempdir().unwrap();
    let host = host(root.path());
    host.set_net_policy(NetPolicy::disabled()).unwrap();
    let api: &dyn HostAPI = &host;
    assert!(api.supports("filesystem.open"));
    assert!(api.supports("filesystem.atomic-write"));
    assert!(api.supports("filesystem.write"));
    assert!(api.supports("filesystem.mkdir"));
    assert!(api.supports("filesystem.rename"));
    assert!(api.supports("filesystem.remove"));
    assert!(!api.supports("process.spawn"));
    assert!(!api.supports("net.connect-tcp"));
    assert!(!api.capabilities().process_kill_tree);
    assert!(!api.capabilities().process_pty);
    assert!(!api.capabilities().fs_watch);
    assert!(!api.capabilities().fs_symlink);
    assert!(!api.capabilities().net_listen);
    assert!(!api.capabilities().net_udp);
    assert!(
        !host
            .tool_capabilities()
            .iter()
            .any(|name| name == "shell" || name == "start_job")
    );
    assert!(host.info().unwrap().shell.is_empty());
    category(
        ProcessApi::spawn(
            api,
            &context(),
            ProcessSpec {
                program: "never-run".into(),
                ..ProcessSpec::default()
            },
        )
        .await,
        ErrorCategory::Unsupported,
    );
    category(
        NetApi::connect_tcp(api, &context(), "127.0.0.1:1".parse().unwrap()).await,
        ErrorCategory::Unsupported,
    );
    category(
        ShellApi::launch(
            &host,
            &context(),
            ShellRequest {
                command: "never-run".into(),
                cwd: None,
                output_bytes: 1024,
            },
        )
        .await,
        ErrorCategory::Unsupported,
    );
    host.disable_process_execution();
    assert!(!HostAPI::capabilities(&host).supports("process.spawn"));
}

#[tokio::test]
async fn typed_handles_share_clones_but_reject_foreign_stale_forged_and_other_principals() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("file"), b"abcdef").unwrap();
    let one = host(root.path());
    let clone = one.clone();
    let two = host(root.path());
    let ctx = context();
    let first = FsApi::open(&one, &ctx, Path::new("file"), read_options())
        .await
        .unwrap();
    let second = FsApi::open(&two, &ctx, Path::new("file"), read_options())
        .await
        .unwrap();
    assert_ne!(first, second);
    assert_eq!(
        FsApi::read(&clone, &ctx, first, 2, 20).await.unwrap(),
        &b"cdef"[..]
    );
    assert!(
        FsApi::read(&clone, &ctx, first, 100, 4)
            .await
            .unwrap()
            .is_empty()
    );
    category(
        FsApi::read(&two, &ctx, first, 0, 1).await,
        ErrorCategory::NotFound,
    );
    category(
        FsApi::read(&one, &ctx, FileHandle(HandleId(0)), 0, 1).await,
        ErrorCategory::NotFound,
    );
    let other = OpContext {
        principal: "other".into(),
        ..context()
    };
    category(
        FsApi::read(&one, &other, first, 0, 1).await,
        ErrorCategory::Permission,
    );
    category(
        FsApi::close(&one, &other, first).await,
        ErrorCategory::Permission,
    );
    assert_eq!(
        FsApi::read(&one, &ctx, first, 0, 1).await.unwrap(),
        &b"a"[..]
    );
    FsApi::close(&clone, &ctx, first).await.unwrap();
    category(
        FsApi::read(&one, &ctx, first, 0, 1).await,
        ErrorCategory::NotFound,
    );
    category(
        FsApi::close(&one, &ctx, first).await,
        ErrorCategory::NotFound,
    );
    let next = FsApi::open(&one, &ctx, Path::new("file"), read_options())
        .await
        .unwrap();
    assert_ne!(first, next);
    FsApi::close(&one, &ctx, next).await.unwrap();
    FsApi::close(&two, &ctx, second).await.unwrap();
}

#[tokio::test]
async fn list_and_list_stream_report_symlinks_without_following_and_deny_direct_link_io() {
    let root = tempfile::tempdir().unwrap();
    let target_dir = root.path().join("real-dir");
    std::fs::create_dir(&target_dir).unwrap();
    std::fs::write(target_dir.join("inside"), b"inside").unwrap();
    std::fs::write(root.path().join("public"), b"public").unwrap();
    let link_path = root.path().join("dir-link");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target_dir, &link_path).unwrap();
    #[cfg(windows)]
    {
        let status = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&link_path)
            .arg(&target_dir)
            .status()
            .unwrap();
        assert!(status.success());
    }
    let host = host(root.path());
    let ctx = context();
    let mut listing = FsApi::list(&host, &ctx, Path::new("."), ListOptions::default())
        .await
        .unwrap();
    listing.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(listing.len(), 3);
    let link_entry = listing.iter().find(|e| e.name == "dir-link").unwrap();
    assert_eq!(link_entry.kind, FileKind::Symlink);

    let mut stream = FsApi::list_stream(&host, &ctx, vec![".".into()], ListOptions::default(), 16)
        .await
        .unwrap();
    let mut streamed = Vec::new();
    while let Some(batch) = std::future::poll_fn(|cx| stream.as_mut().poll_next(cx)).await {
        streamed.extend(batch.unwrap());
    }
    let streamed_link = streamed.iter().find(|e| e.name == "dir-link").unwrap();
    assert_eq!(streamed_link.kind, FileKind::Symlink);

    category(
        FsApi::stat(&host, &ctx, Path::new("dir-link/inside")).await,
        ErrorCategory::Permission,
    );
    category(
        FsApi::open(&host, &ctx, Path::new("dir-link/inside"), read_options()).await,
        ErrorCategory::Permission,
    );
    category(
        FsApi::list(&host, &ctx, Path::new("dir-link"), ListOptions::default()).await,
        ErrorCategory::Permission,
    );
    category(
        FsApi::atomic_write(&host, &ctx, Path::new("dir-link/new"), Bytes::from_static(b"bad"))
            .await,
        ErrorCategory::Permission,
    );
    assert!(!target_dir.join("new").exists());
}

#[tokio::test]
async fn contexts_bound_handle_lifetime_and_reject_expired_or_cancelled_admission() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("file"), b"abc").unwrap();
    let host = host(root.path());
    let ctx = context();
    let handle = FsApi::open(&host, &ctx, Path::new("file"), read_options())
        .await
        .unwrap();
    ctx.cancel.cancel();
    let error = FsApi::read(&host, &context(), handle, 0, 1)
        .await
        .unwrap_err();
    assert!(matches!(
        error.category,
        ErrorCategory::Cancelled | ErrorCategory::NotFound
    ));
    category(
        FsApi::stat(&host, &ctx, Path::new("file")).await,
        ErrorCategory::Cancelled,
    );
    category(
        FsApi::atomic_write(
            &host,
            &ctx,
            Path::new("cancelled"),
            Bytes::from_static(b"x"),
        )
        .await,
        ErrorCategory::Cancelled,
    );
    let expired = OpContext {
        deadline: Some(Instant::now() - Duration::from_secs(1)),
        ..context()
    };
    category(
        FsApi::open(&host, &expired, Path::new("file"), read_options()).await,
        ErrorCategory::Timeout,
    );
    assert!(!root.path().join("cancelled").exists());
    // A fresh principal-matching cleanup context can release an expired handle;
    // the cancellation watcher may already have completed the same cleanup.
    if let Err(error) = FsApi::close(&host, &context(), handle).await {
        assert_eq!(error.category, ErrorCategory::NotFound);
    }
}

#[tokio::test]
async fn byte_publication_preserves_versions() {
    let root = tempfile::tempdir().unwrap();
    let host = host(root.path());
    let ctx = context();
    let original = Host::write(
        &host,
        WriteRequest {
            path: "file".into(),
            content: "before".into(),
            precondition: WritePrecondition::Missing,
        },
        CancellationToken::new(),
    )
    .await
    .unwrap();
    let bytes = Bytes::from_static(&[0, 0xff, b'a', b'\n']);
    FsApi::atomic_write(&host, &ctx, Path::new("file"), bytes.clone())
        .await
        .unwrap();
    assert!(matches!(
        Host::write(
            &host,
            WriteRequest {
                path: "file".into(),
                content: "stale".into(),
                precondition: WritePrecondition::Version(original.version)
            },
            CancellationToken::new()
        )
        .await,
        Err(ToolError::FileConflict)
    ));
    assert_eq!(
        host.read_file("file".into(), 1024, CancellationToken::new())
            .await
            .unwrap(),
        bytes.as_ref()
    );
    FsApi::atomic_write(&host, &ctx, Path::new("new"), Bytes::new())
        .await
        .unwrap();
    assert_eq!(
        FsApi::stat(&host, &ctx, Path::new("new"))
            .await
            .unwrap()
            .size,
        0
    );
    assert!(std::fs::read_dir(root.path()).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".microcrab-write-")
    }));
}

#[tokio::test]
async fn confinement_limits_and_unsupported_refinements_have_no_side_effects() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("file"), b"abc").unwrap();
    std::fs::write(root.path().join(".hidden"), b"hidden").unwrap();
    let host = host(root.path());
    let ctx = context();
    for path in ["NUL", "file:stream", "file.", "missing/child"] {
        assert!(
            FsApi::atomic_write(&host, &ctx, Path::new(path), Bytes::from_static(b"x"))
                .await
                .is_err()
        );
    }
    let listing = FsApi::list(&host, &ctx, Path::new("."), ListOptions::default())
        .await
        .unwrap();
    assert_eq!(listing.len(), 1);
    assert_eq!(listing[0].name, "file");
    let handle = FsApi::open(&host, &ctx, Path::new("file"), read_options())
        .await
        .unwrap();
    category(
        FsApi::read(&host, &ctx, handle, 0, 1024 * 1024 + 1).await,
        ErrorCategory::Io,
    );
    category(
        FsApi::read(&host, &ctx, handle, u64::MAX, 1).await,
        ErrorCategory::Io,
    );
    category(
        FsApi::write(&host, &ctx, handle, 0, Bytes::from_static(b"x")).await,
        ErrorCategory::Permission,
    );
    FsApi::close(&host, &ctx, handle).await.unwrap();
    assert_eq!(std::fs::read(root.path().join("file")).unwrap(), b"abc");
}

#[tokio::test]
async fn filesystem_mutable_handles_dir_ops_and_temp_cancellation() {
    let root = tempfile::tempdir().unwrap();
    let host = host(root.path());
    let ctx = context();

    FsApi::mkdir(&host, &ctx, Path::new("a/b/c"), true)
        .await
        .unwrap();
    assert!(root.path().join("a/b/c").is_dir());
    category(
        FsApi::mkdir(&host, &ctx, Path::new("a/b/c"), false).await,
        ErrorCategory::Conflict,
    );
    category(
        FsApi::mkdir(&host, &ctx, Path::new("missing/one"), false).await,
        ErrorCategory::NotFound,
    );

    let rw = OpenOptions {
        read: true,
        write: true,
        create: true,
        truncate: true,
        ..OpenOptions::default()
    };
    let h = FsApi::open(&host, &ctx, Path::new("a/b/data.bin"), rw)
        .await
        .unwrap();
    assert_eq!(
        FsApi::write(&host, &ctx, h, 0, Bytes::from_static(b"hello world"))
            .await
            .unwrap(),
        11
    );
    FsApi::fsync(&host, &ctx, h).await.unwrap();
    assert_eq!(
        FsApi::read(&host, &ctx, h, 6, 5).await.unwrap(),
        &b"world"[..]
    );
    FsApi::close(&host, &ctx, h).await.unwrap();

    // Exclusive create conflicts on second call.
    category(
        FsApi::open(
            &host,
            &ctx,
            Path::new("a/b/data.bin"),
            OpenOptions {
                write: true,
                create: true,
                exclusive: true,
                ..OpenOptions::default()
            },
        )
        .await,
        ErrorCategory::Conflict,
    );

    // Recursive list respects hidden filter & emits forward-slash paths.
    std::fs::write(root.path().join("a/.secret"), b"x").unwrap();
    let tree = FsApi::list(
        &host,
        &ctx,
        Path::new("a"),
        ListOptions {
            recursive: true,
            include_hidden: false,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let names: Vec<_> = tree.iter().map(|entry| entry.name.as_str()).collect();
    assert_eq!(names, vec!["b", "b/c", "b/data.bin"]);

    // Rename & remove.
    FsApi::rename(
        &host,
        &ctx,
        Path::new("a/b/data.bin"),
        Path::new("a/b/moved.bin"),
    )
    .await
    .unwrap();
    assert!(!root.path().join("a/b/data.bin").exists());
    assert_eq!(
        std::fs::read(root.path().join("a/b/moved.bin")).unwrap(),
        b"hello world"
    );
    FsApi::remove(&host, &ctx, Path::new("a"), true)
        .await
        .unwrap();
    assert!(!root.path().join("a").exists());

    // Cancelling the owner context cleans up un-renamed create_temp files even after close.
    let temp_ctx = context();
    let (temp_path, temp_handle) = FsApi::create_temp(&host, &temp_ctx, Path::new("."))
        .await
        .unwrap();
    assert!(root.path().join(&temp_path).exists());
    FsApi::close(&host, &temp_ctx, temp_handle).await.unwrap();
    assert!(root.path().join(&temp_path).exists());
    temp_ctx.cancel.cancel();
    tokio::time::timeout(Duration::from_secs(2), async {
        while root.path().join(&temp_path).exists() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn net_primitives_cover_dns_tcp_udp_policy_and_real_pending_cancellation() {
    let root = tempfile::tempdir().unwrap();
    let host = host(root.path());
    let ctx = context();

    // DNS resolve works for localhost / literal IP.
    let ips = NetApi::resolve(&host, &ctx, "localhost").await.unwrap();
    assert!(!ips.is_empty());

    // TCP listen + connect + accept + concurrent read/write + close.
    let listener = NetApi::listen_tcp(&host, &ctx, "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    // Bind another server directly to grab a free ephemeral port for client connect test,
    // and test host.listen_tcp + accept by connecting from tokio TcpStream on a known port.
    let raw_server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = raw_server.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let (mut stream, _) = raw_server.accept().await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        stream.write_all(b"pong").await.unwrap();
        // Keep socket open briefly so a concurrent read cancellation can be observed.
        tokio::time::sleep(Duration::from_secs(5)).await;
    });

    let client = NetApi::connect_tcp(&host, &ctx, server_addr).await.unwrap();
    assert_eq!(
        NetApi::write(&host, &ctx, client, Bytes::from_static(b"ping"))
            .await
            .unwrap(),
        4
    );
    assert_eq!(
        NetApi::read(&host, &ctx, client, 4).await.unwrap(),
        &b"pong"[..]
    );

    // Real cancellation on a blocked pending read.
    let read_ctx = OpContext {
        cancel: CancellationToken::new(),
        ..context()
    };
    let cancel_trigger = read_ctx.cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(30)).await;
        cancel_trigger.cancel();
    });
    let err = tokio::time::timeout(Duration::from_secs(2), NetApi::read(&host, &read_ctx, client, 64))
        .await
        .expect("pending read must cancel promptly")
        .unwrap_err();
    assert_eq!(err.category, ErrorCategory::Cancelled);

    // Real cancellation on a blocked pending accept.
    let accept_ctx = OpContext {
        cancel: CancellationToken::new(),
        ..context()
    };
    let accept_trigger = accept_ctx.cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(30)).await;
        accept_trigger.cancel();
    });
    let err = tokio::time::timeout(Duration::from_secs(2), NetApi::accept(&host, &accept_ctx, listener))
        .await
        .expect("pending accept must cancel promptly")
        .unwrap_err();
    assert_eq!(err.category, ErrorCategory::Cancelled);

    NetApi::close_socket(&host, &ctx, client).await.unwrap();
    NetApi::close_listener(&host, &ctx, listener).await.unwrap();
    server_task.abort();

    // UDP bind, send_to, recv_from, pending cancellation, close_udp.
    let udp_peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = udp_peer.local_addr().unwrap();
    let udp = NetApi::bind_udp(&host, &ctx, "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    assert_eq!(
        NetApi::send_to(&host, &ctx, udp, peer_addr, Bytes::from_static(b"dgram"))
            .await
            .unwrap(),
        5
    );
    let mut recv_buf = [0u8; 16];
    let (n, sender_addr) = udp_peer.recv_from(&mut recv_buf).await.unwrap();
    assert_eq!(&recv_buf[..n], b"dgram");
    udp_peer.send_to(b"reply", sender_addr).await.unwrap();
    let datagram = NetApi::recv_from(&host, &ctx, udp, 64).await.unwrap();
    assert_eq!(datagram.addr, peer_addr);
    assert_eq!(&datagram.data[..], b"reply");

    let udp_cancel_ctx = OpContext {
        cancel: CancellationToken::new(),
        ..context()
    };
    let udp_trigger = udp_cancel_ctx.cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(30)).await;
        udp_trigger.cancel();
    });
    let err = tokio::time::timeout(
        Duration::from_secs(2),
        NetApi::recv_from(&host, &udp_cancel_ctx, udp, 64),
    )
    .await
    .expect("pending udp recv_from must cancel promptly")
    .unwrap_err();
    assert_eq!(err.category, ErrorCategory::Cancelled);
    NetApi::close_udp(&host, &ctx, udp).await.unwrap();

    // Host-side (host/IP, port) policy enforcement.
    host.set_net_policy(NetPolicy {
        allow_outbound: vec![NetRule::parse(&format!("127.0.0.1:{}", server_addr.port())).unwrap()],
        ..NetPolicy::default()
    })
    .unwrap();
    let denied_addr: SocketAddr = format!("127.0.0.1:{}", peer_addr.port()).parse().unwrap();
    category(
        NetApi::connect_tcp(&host, &ctx, denied_addr).await,
        ErrorCategory::Permission,
    );
}

#[cfg(unix)]
#[tokio::test]
async fn filesystem_primitives_reject_symlinks_and_hardlinks() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("secret"), b"secret").unwrap();
    std::os::unix::fs::symlink(outside.path(), root.path().join("link")).unwrap();
    std::fs::hard_link(outside.path().join("secret"), root.path().join("hardlink")).unwrap();
    let host = host(root.path());
    let ctx = context();
    category(
        FsApi::stat(&host, &ctx, Path::new("link/secret")).await,
        ErrorCategory::Permission,
    );
    category(
        FsApi::open(&host, &ctx, Path::new("link/secret"), read_options()).await,
        ErrorCategory::Permission,
    );
    assert!(
        FsApi::open(&host, &ctx, Path::new("hardlink"), read_options())
            .await
            .is_err()
    );
    assert!(
        FsApi::atomic_write(
            &host,
            &ctx,
            Path::new("hardlink"),
            Bytes::from_static(b"overwrite")
        )
        .await
        .is_err()
    );
    assert_eq!(
        std::fs::read(outside.path().join("secret")).unwrap(),
        b"secret"
    );
}

#[tokio::test]
async fn cancelled_list_releases_workspace_with_an_undrained_reader() {
    use microcrab_host_api::stream::StreamExt;

    let root = tempfile::tempdir().unwrap();
    for i in 0..32 {
        std::fs::write(root.path().join(i.to_string()), []).unwrap();
    }
    let host = host(root.path());
    let ctx = context();
    let mut listing = FsApi::list_stream(&host, &ctx, vec![".".into()], ListOptions::default(), 1)
        .await
        .unwrap();
    assert_eq!(listing.next().await.unwrap().unwrap().len(), 1);

    let writer = context();
    let mkdir = FsApi::mkdir(&host, &writer, Path::new("after"), false);
    tokio::pin!(mkdir);
    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut mkdir)
            .await
            .is_err()
    );
    ctx.cancel.cancel();
    tokio::time::timeout(Duration::from_secs(5), mkdir)
        .await
        .expect("cancelled listing must release the workspace without another poll")
        .unwrap();

    while let Some(batch) = listing.next().await {
        if let Err(error) = batch {
            assert_eq!(error.category, ErrorCategory::Cancelled);
            assert!(listing.next().await.is_none());
            return;
        }
    }
    panic!("cancelled listing must carry its terminal cause");
}

#[tokio::test]
async fn list_depth_and_stream_support_bfs_and_early_drop() {
    use microcrab_host_api::stream::StreamExt;
    use std::path::PathBuf;
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("alpha/deep/leaf")).unwrap();
    std::fs::create_dir_all(root.path().join("beta")).unwrap();
    std::fs::write(root.path().join("top.txt"), b"top").unwrap();
    std::fs::write(root.path().join("alpha/mid.txt"), b"mid").unwrap();
    std::fs::write(root.path().join("alpha/deep/leaf/end.txt"), b"end").unwrap();
    std::fs::write(root.path().join("beta/side.txt"), b"side").unwrap();

    let host = host(root.path());
    let ctx = context();

    // depth = 1 lists only direct children.
    let d1 = FsApi::list(
        &host,
        &ctx,
        Path::new("."),
        ListOptions {
            recursive: true,
            include_hidden: false,
            depth: Some(1),
        },
    )
    .await
    .unwrap();
    let d1_names: Vec<_> = d1.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(d1_names, vec!["alpha", "beta", "top.txt"]);

    // depth = 2 includes level 1 and level 2, stopping before level 3.
    let d2 = FsApi::list(
        &host,
        &ctx,
        Path::new("."),
        ListOptions {
            recursive: true,
            include_hidden: false,
            depth: Some(2),
        },
    )
    .await
    .unwrap();
    let d2_names: Vec<_> = d2.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        d2_names,
        vec!["alpha", "alpha/deep", "alpha/mid.txt", "beta", "beta/side.txt", "top.txt"]
    );

    // list_stream emits BFS batches across multiple roots and can stop early by dropping stream.
    let mut stream = FsApi::list_stream(
        &host,
        &ctx,
        vec![PathBuf::from("alpha"), PathBuf::from("beta")],
        ListOptions {
            recursive: true,
            include_hidden: false,
            depth: Some(2),
        },
        2,
    )
    .await
    .unwrap();
    let first = stream.next().await.unwrap().unwrap();
    assert_eq!(first.len(), 2);
    drop(stream);
}
