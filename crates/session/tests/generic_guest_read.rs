//! A maintained coding read returns large nonprocess results without Final-budget loss.
#![cfg(feature = "wasm")]
use async_trait::async_trait;
use microcrab_host_api::{
    FsApi, Host, HostAPI, HostInfo, OpContext, ProcessApi, ReadOutput, ReadRequest, ToolError,
    filesystem::{DirEntry, FileHandle, FileMeta, ListOptions, OpenOptions},
};
use microcrab_host_native::{NativeHost, ResourceLimits};
use microcrab_protocol::{Response, ToolCall};
use microcrab_session::{
    Auditor, Client, Limits, Session, VariableView,
    context::{Content, ContentItem},
    runtime::{
        Runtime, ToolRegistration,
        execution::ExecutionStatus,
        tool::DenyAll,
        wasm::{WasmAgent, WasmLimits},
    },
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio_util::sync::CancellationToken;
struct Once(Mutex<bool>);
#[async_trait]
impl Client for Once {
    async fn complete(
        &self,
        _: &Content,
        _: &dyn Auditor,
        _: &dyn VariableView,
        _: CancellationToken,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        let mut first = self.0.lock().unwrap();
        let calls = if *first {
            *first = false;
            vec![ToolCall {
                provider_metadata: None,
                id: "large-native-read".into(),
                name: "read".into(),
                arguments: json!({"path":"large.txt","offset_line":1,"max_lines":2000,"max_bytes":65536}),
            }]
        } else {
            vec![]
        };
        Ok(Response {
            provider_metadata: None,
            content: "done".into(),
            tool_calls: calls,
            usage: Default::default(),
        })
    }
}
struct ResolvedGlobTurns(Mutex<usize>);
#[async_trait]
impl Client for ResolvedGlobTurns {
    async fn complete(
        &self,
        content: &Content,
        _: &dyn Auditor,
        variables: &dyn VariableView,
        _: CancellationToken,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        let mut step = self.0.lock().unwrap();
        if *step == 0 {
            assert_eq!(
                variables.get("glob_ignored"),
                Some(json!(["sub/nested.png", "target/"]))
            );
        }
        let has_rg = content.tools.iter().any(|tool| tool.name == "rg");
        let target = json!({"root":".", "pattern":"target/hello.png"});
        let (name, arguments) = match *step {
            4 => (
                "glob",
                json!({"root":".", "pattern":"target/hello.png", "ignored_list":["target/"]}),
            ),
            6 => (
                "glob",
                json!({"root":".", "pattern":"target/hello.png", "ignored_list":[]}),
            ),
            8 => (
                "glob",
                json!({"root":".", "pattern":"target/hello.png", "ignored_list":null}),
            ),
            12 => (
                "glob",
                json!({"root":".", "pattern":"*", "ignored_list":[], "include_directories":true}),
            ),
            14 if has_rg => (
                "rg",
                json!({"paths":["."], "pattern":"needle+[hit]", "fixed_strings":true}),
            ),
            14 => (
                "grep",
                json!({"root":".", "pattern":"needle+[hit]", "literal":true}),
            ),
            _ => ("glob", target),
        };
        let tool_calls = if (*step).is_multiple_of(2) {
            vec![ToolCall {
                id: format!("coding-search-{}", *step),
                name: name.into(),
                arguments,
                provider_metadata: None,
            }]
        } else {
            vec![]
        };
        *step += 1;
        Ok(Response {
            content: "done".into(),
            tool_calls,
            provider_metadata: None,
            usage: Default::default(),
        })
    }
}

#[tokio::test]
#[ignore = "set MICROCRAB_CODING_WASM to the current Zig Coding Component"]
async fn maintained_coding_glob_injects_concrete_live_paths_only_on_the_dispatch_copy() {
    let root = tempfile::tempdir().unwrap();
    for dir in ["sub", "target"] {
        std::fs::create_dir(root.path().join(dir)).unwrap();
    }
    for name in ["sub/nested.png", "target/hello.png"] {
        std::fs::write(root.path().join(name), b"fixture").unwrap();
    }
    std::fs::write(root.path().join("note.txt"), "needle+[hit]\n").unwrap();
    std::fs::write(root.path().join(".gitignore"), "target/\n").unwrap();
    std::fs::write(root.path().join("sub/.ignore"), "*.png\n").unwrap();
    let host = Arc::new(NativeHost::new(root.path(), ResourceLimits::default()).unwrap());
    let bytes = std::fs::read(std::env::var_os("MICROCRAB_CODING_WASM").unwrap()).unwrap();
    let agent = WasmAgent::load_selected(
        &bytes,
        WasmLimits::default(),
        host.clone(),
        "coding",
        "plan",
    )
    .unwrap();
    let runtime = Runtime::new(
        agent
            .tools()
            .into_iter()
            .map(ToolRegistration::Wasm)
            .collect(),
        Arc::new(DenyAll),
    )
    .unwrap()
    .with_agent_binding(agent.lifecycle())
    .unwrap();
    let session = Session::builder(ResolvedGlobTurns(Mutex::new(0)), runtime)
        .session_id("coding-resolved-glob")
        .host(host)
        .agent(agent.agents()[0].clone())
        .build()
        .unwrap();
    session.select_mode("plan").await.unwrap();
    session.submit("initial exclusions").await.unwrap();
    let state = session.state_handle();
    std::fs::write(root.path().join(".gitignore"), "*.png\n").unwrap();
    state.inject("glob_ignored", json!([])).await.unwrap();
    session.submit("edited exclusions").await.unwrap();
    session.submit("per-call override").await.unwrap();
    state
        .inject("glob_ignored", json!({"status":"unavailable"}))
        .await
        .unwrap();
    session
        .submit("explicit empty list despite unavailable state")
        .await
        .unwrap();
    session.submit("explicit null is rejected").await.unwrap();
    session
        .submit("unavailable default is rejected")
        .await
        .unwrap();
    session
        .submit("group directory and file matches")
        .await
        .unwrap();
    session.submit("match text literally").await.unwrap();
    let items = session.messages();
    let calls: Vec<_> = items
        .iter()
        .filter_map(|item| match item {
            ContentItem::Assistant { tool_calls, .. } => Some(tool_calls),
            _ => None,
        })
        .flatten()
        .filter(|call| call.id.starts_with("coding-search-"))
        .collect();
    assert_eq!(calls.len(), 8);
    for index in [0, 1, 5] {
        assert!(calls[index].arguments.get("ignored_list").is_none());
    }
    assert_eq!(calls[2].arguments["ignored_list"], json!(["target/"]));
    assert_eq!(calls[3].arguments["ignored_list"], json!([]));
    assert_eq!(calls[4].arguments["ignored_list"], Value::Null);
    let output: Vec<Value> = items
        .iter()
        .filter_map(|item| match item {
            ContentItem::Tool {
                call_id, content, ..
            } if call_id.starts_with("coding-search-") => {
                Some(serde_json::from_str(content).unwrap())
            }
            _ => None,
        })
        .collect();
    assert_eq!(output.len(), 8);
    let matched_file = std::path::Path::new("target").join("hello.png");
    for index in [0, 1, 2, 3] {
        let groups = if matches!(index, 1 | 3) {
            json!([{"kind":"file","path":[matched_file]}])
        } else {
            json!([])
        };
        assert_eq!(output[index], json!({"groups":groups,"truncated":false}));
    }
    for index in [4, 5] {
        assert_eq!(
            output[index]["diagnostic"]["code"], "invalid_argument",
            "{}",
            output[index]
        );
        assert!(
            output[index]["error"]
                .as_str()
                .unwrap()
                .contains("ignored_list")
        );
    }
    assert_eq!(
        output[6],
        json!({"groups":[
            {"kind":"file","path":["note.txt"]},
            {"kind":"directory","path":["sub","target"]}
        ],"truncated":false})
    );
    if calls[7].name == "rg" {
        assert_eq!(output[7]["matched"], true, "rg output: {}", output[7]);
        assert!(
            output[7]["stdout"]
                .as_str()
                .unwrap()
                .contains("note.txt:1:needle+[hit]"),
            "rg output: {}",
            output[7]
        );
    } else {
        assert_eq!(output[7]["matches"][0]["path"], "note.txt");
        assert_eq!(output[7]["matches"][0]["line"], 1);
        assert_eq!(output[7]["matches"].as_array().unwrap().len(), 1);
    }
    session.close().await.unwrap();
}

// NativeHost can authenticate production file-version scope on Linux only.
// This adapter supplies an identity for a single temporary test workspace.
struct VersionedReadHost(Arc<NativeHost>);
impl ProcessApi for VersionedReadHost {}
impl microcrab_host_api::ShellApi for VersionedReadHost {}
#[async_trait]
impl FsApi for VersionedReadHost {
    async fn stat(
        &self,
        ctx: &OpContext,
        path: &std::path::Path,
    ) -> microcrab_host_api::types::Result<FileMeta> {
        self.0.stat(ctx, path).await
    }
    async fn list(
        &self,
        ctx: &OpContext,
        path: &std::path::Path,
        options: ListOptions,
    ) -> microcrab_host_api::types::Result<Vec<DirEntry>> {
        self.0.list(ctx, path, options).await
    }
    async fn open(
        &self,
        ctx: &OpContext,
        path: &std::path::Path,
        options: OpenOptions,
    ) -> microcrab_host_api::types::Result<FileHandle> {
        self.0.open(ctx, path, options).await
    }
    async fn read(
        &self,
        ctx: &OpContext,
        handle: FileHandle,
        offset: u64,
        len: usize,
    ) -> microcrab_host_api::types::Result<microcrab_host_api::Bytes> {
        FsApi::read(&*self.0, ctx, handle, offset, len).await
    }
    async fn close(
        &self,
        ctx: &OpContext,
        handle: FileHandle,
    ) -> microcrab_host_api::types::Result<()> {
        self.0.close(ctx, handle).await
    }
}
impl microcrab_host_api::NetApi for VersionedReadHost {}
impl HostAPI for VersionedReadHost {
    fn platform(&self) -> microcrab_host_api::Platform {
        self.0.platform()
    }
    fn capabilities(&self) -> &microcrab_host_api::Capabilities {
        self.0.capabilities()
    }
    fn supports(&self, operation: &str) -> bool {
        !operation.starts_with("process.") && self.0.supports(operation)
    }
}
#[async_trait]
impl Host for VersionedReadHost {
    fn info(&self) -> Result<HostInfo, ToolError> {
        self.0.info()
    }

    fn file_version_authority(&self) -> Option<String> {
        Some("coding-buffered-read-test-workspace".into())
    }

    fn tool_capabilities(&self) -> Vec<String> {
        vec!["read".into()]
    }

    async fn normalize_resource(
        &self,
        path: std::path::PathBuf,
        cancel: CancellationToken,
    ) -> Result<String, ToolError> {
        self.0.normalize_resource(path, cancel).await
    }

    async fn read_text(
        &self,
        request: ReadRequest,
        cancel: CancellationToken,
    ) -> Result<ReadOutput, ToolError> {
        self.0.read_text(request, cancel).await
    }

    async fn glob_ignored_paths(&self, ctx: &OpContext) -> Result<Vec<String>, ToolError> {
        self.0.glob_ignored_paths(ctx).await
    }

    async fn glob_with_ignored_paths(
        &self,
        ctx: &OpContext,
        request: microcrab_host_api::GlobRequest,
        paths: Vec<String>,
    ) -> Result<microcrab_host_api::ResolvedGlobOutput, ToolError> {
        self.0.glob_with_ignored_paths(ctx, request, paths).await
    }
}

#[tokio::test]
async fn maintained_coding_large_read_preserves_escaped_unicode_through_closed_buffer_pages_and_explicit_release()
 {
    let root = tempfile::tempdir().unwrap();
    let mut content = String::new();
    let mut line = 0;
    while content.len() < 32 * 1024 {
        line += 1;
        content.push_str(&format!("line-{line:04}\t\"quoted\"\\path 界🙂\u{0001}\n"));
    }
    assert!(line < 2000 && content.len() < 65536);
    std::fs::write(root.path().join("large.txt"), &content).unwrap();
    let numbered = content
        .split_inclusive('\n')
        .enumerate()
        .map(|(index, text)| format!("{}\t{}", index + 1, text))
        .collect::<String>();
    let bytes = std::fs::read(
        std::env::var_os("MICROCRAB_CODING_WASM")
            .expect("parent gate supplies the freshly built coding component"),
    )
    .unwrap();
    let local = Arc::new(NativeHost::new(root.path(), ResourceLimits::default()).unwrap());
    let host: Arc<dyn Host> = if local.file_version_authority().is_some() {
        local.clone()
    } else {
        Arc::new(VersionedReadHost(local.clone()))
    };
    let agent = WasmAgent::load_selected(
        &bytes,
        WasmLimits::default(),
        host.clone(),
        "coding",
        "build",
    )
    .unwrap();
    let runtime = Runtime::new(
        agent
            .tools()
            .into_iter()
            .map(ToolRegistration::Wasm)
            .collect(),
        Arc::new(DenyAll),
    )
    .unwrap()
    .with_agent_binding(agent.lifecycle())
    .unwrap();
    let session = Session::builder(Once(Mutex::new(true)), runtime)
        .session_id("coding-buffered-read")
        .host(host.clone())
        .agent(agent.agents()[0].clone())
        .limits(Limits {
            max_tool_output_bytes: 256 * 1024,
            ..Limits::default()
        })
        .build()
        .unwrap();
    session.select_mode("plan").await.unwrap();
    tokio::time::timeout(
        Duration::from_secs(20),
        session.submit("read the complete bounded file"),
    )
    .await
    .expect("read must settle the tool turn")
    .unwrap();
    let result_text = session
        .messages()
        .iter()
        .find_map(|item| match item {
            ContentItem::Tool {
                call_id, content, ..
            } if call_id == "large-native-read" => Some(content.clone()),
            _ => None,
        })
        .expect("actual maintained coding read returns a tool result");
    assert!(
        !ProcessApi::has_running_processes(local.as_ref()),
        "a nonprocess read does not acquire process ownership"
    );
    let rows = session.executions().snapshot();
    // Init + read + Coding lifecycle@0.13.3 hooks (`before_turn_complete`, `on_turn_ended`).
    assert_eq!(rows.len(), 4, "{rows:?}");
    assert!(
        rows.iter()
            .all(|row| { row.status == ExecutionStatus::Succeeded && row.output.is_none() })
    );
    assert_eq!(rows.iter().filter(|row| row.tool == "read").count(), 1);
    assert!(!session.executions().has_pending());
    let decoded: Value = serde_json::from_str(&result_text).unwrap();
    assert_eq!(decoded["content"], numbered);
    assert_eq!(decoded["start_line"], 1);
    assert_eq!(decoded["truncated"], false);
    assert!(decoded["next_line"].is_null());
    let exact = format!("{:x}", Sha256::digest(content.as_bytes()));
    assert_eq!(decoded["file_hash"], format!("fv_{}", &exact[..16]));
    session.close().await.unwrap();
    assert!(!ProcessApi::has_running_processes(local.as_ref()));
}

#[tokio::test]
#[ignore = "set MICROCRAB_CODING_WASM to the current Zig Coding Component"]
async fn maintained_coding_layered_fs_async_prunes_target_and_nested_git_across_waves() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct RecordedStreamCall {
        paths: Vec<String>,
        depth: Option<u32>,
    }

    struct CountingStreamHost {
        inner: Arc<NativeHost>,
        sync_list_calls: AtomicUsize,
        stream_calls: Mutex<Vec<RecordedStreamCall>>,
    }

    impl ProcessApi for CountingStreamHost {}
    impl microcrab_host_api::ShellApi for CountingStreamHost {}
    impl microcrab_host_api::NetApi for CountingStreamHost {}

    #[async_trait]
    impl FsApi for CountingStreamHost {
        async fn stat(
            &self,
            ctx: &OpContext,
            path: &std::path::Path,
        ) -> microcrab_host_api::types::Result<FileMeta> {
            self.inner.stat(ctx, path).await
        }

        async fn list(
            &self,
            ctx: &OpContext,
            path: &std::path::Path,
            options: ListOptions,
        ) -> microcrab_host_api::types::Result<Vec<DirEntry>> {
            self.sync_list_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.list(ctx, path, options).await
        }

        async fn list_stream(
            &self,
            ctx: &OpContext,
            paths: Vec<std::path::PathBuf>,
            options: ListOptions,
            batch_size: usize,
        ) -> microcrab_host_api::types::Result<
            microcrab_host_api::BoxStream<Vec<microcrab_host_api::filesystem::ListBatchEntry>>,
        > {
            self.stream_calls.lock().unwrap().push(RecordedStreamCall {
                paths: paths
                    .iter()
                    .map(|p| p.to_string_lossy().replace('\\', "/"))
                    .collect(),
                depth: options.depth,
            });
            self.inner
                .list_stream(ctx, paths, options, batch_size)
                .await
        }

        async fn open(
            &self,
            ctx: &OpContext,
            path: &std::path::Path,
            options: OpenOptions,
        ) -> microcrab_host_api::types::Result<FileHandle> {
            self.inner.open(ctx, path, options).await
        }

        async fn read(
            &self,
            ctx: &OpContext,
            handle: FileHandle,
            offset: u64,
            len: usize,
        ) -> microcrab_host_api::types::Result<microcrab_host_api::Bytes> {
            FsApi::read(&*self.inner, ctx, handle, offset, len).await
        }

        async fn close(
            &self,
            ctx: &OpContext,
            handle: FileHandle,
        ) -> microcrab_host_api::types::Result<()> {
            self.inner.close(ctx, handle).await
        }
    }

    impl HostAPI for CountingStreamHost {
        fn platform(&self) -> microcrab_host_api::Platform {
            self.inner.platform()
        }

        fn capabilities(&self) -> &microcrab_host_api::Capabilities {
            self.inner.capabilities()
        }

        fn supports(&self, operation: &str) -> bool {
            !operation.starts_with("process.") && self.inner.supports(operation)
        }
    }

    #[async_trait]
    impl Host for CountingStreamHost {
        fn info(&self) -> Result<HostInfo, ToolError> {
            self.inner.info()
        }

        fn file_version_authority(&self) -> Option<String> {
            Some("coding-layered-traversal-test".into())
        }

        fn tool_capabilities(&self) -> Vec<String> {
            vec!["glob".into(), "grep".into(), "read".into()]
        }

        async fn normalize_resource(
            &self,
            path: std::path::PathBuf,
            cancel: CancellationToken,
        ) -> Result<String, ToolError> {
            self.inner.normalize_resource(path, cancel).await
        }

        async fn read_text(
            &self,
            request: ReadRequest,
            cancel: CancellationToken,
        ) -> Result<ReadOutput, ToolError> {
            self.inner.read_text(request, cancel).await
        }

        async fn glob_ignored_paths(&self, ctx: &OpContext) -> Result<Vec<String>, ToolError> {
            self.inner.glob_ignored_paths(ctx).await
        }

        async fn glob_with_ignored_paths(
            &self,
            ctx: &OpContext,
            request: microcrab_host_api::GlobRequest,
            paths: Vec<String>,
        ) -> Result<microcrab_host_api::ResolvedGlobOutput, ToolError> {
            self.inner
                .glob_with_ignored_paths(ctx, request, paths)
                .await
        }
    }

    struct SearchTurns(Mutex<usize>);
    #[async_trait]
    impl Client for SearchTurns {
        async fn complete(
            &self,
            _: &Content,
            _: &dyn Auditor,
            _: &dyn VariableView,
            _: CancellationToken,
        ) -> Result<Response, microcrab_generate_transport::Error> {
            let mut turn = self.0.lock().unwrap();
            let calls = match *turn {
                0 => vec![ToolCall {
                    provider_metadata: None,
                    id: "layered-glob".into(),
                    name: "glob".into(),
                    arguments: json!({"root": ".", "pattern": "**/*.rs"}),
                }],
                2 => vec![ToolCall {
                    provider_metadata: None,
                    id: "layered-grep".into(),
                    name: "grep".into(),
                    arguments: json!({"root": ".", "pattern": "fn deep", "literal": true}),
                }],
                _ => Vec::new(),
            };
            *turn += 1;
            Ok(Response {
                content: "done".into(),
                tool_calls: calls,
                provider_metadata: None,
                usage: Default::default(),
            })
        }
    }

    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join(".git/objects/00")).unwrap();
    std::fs::create_dir_all(root.path().join("target/nested")).unwrap();
    std::fs::create_dir_all(root.path().join("sub/.git")).unwrap();
    std::fs::create_dir_all(root.path().join("sub/nested")).unwrap();
    std::fs::write(
        root.path().join(".gitignore"),
        "target/\n*.log\n!keep.log\n",
    )
    .unwrap();
    std::fs::write(root.path().join(".git/objects/00/deadbeef"), b"obj").unwrap();
    std::fs::write(root.path().join("target/AGENTS.md"), b"ignored doc").unwrap();
    for i in 0..40 {
        std::fs::write(
            root.path().join(format!("target/nested/item_{i:02}.rs")),
            b"pub fn ignored() {}\n",
        )
        .unwrap();
    }
    std::fs::write(root.path().join("sub/.gitignore"), "*.tmp\n").unwrap();
    std::fs::write(root.path().join("sub/.git/HEAD"), b"ref: refs/heads/main\n").unwrap();
    std::fs::write(root.path().join("sub/ignored.tmp"), b"tmp").unwrap();
    std::fs::write(
        root.path().join("sub/nested/deep.rs"),
        b"pub fn deep() {}\n",
    )
    .unwrap();
    std::fs::write(root.path().join("AGENTS.md"), b"root doc").unwrap();
    std::fs::write(root.path().join("sub/AGENTS.md"), b"sub doc").unwrap();
    std::fs::write(root.path().join("keep.log"), b"keep").unwrap();
    std::fs::write(root.path().join("drop.log"), b"drop").unwrap();

    let local = Arc::new(NativeHost::new(root.path(), ResourceLimits::default()).unwrap());
    let host = Arc::new(CountingStreamHost {
        inner: local,
        sync_list_calls: AtomicUsize::new(0),
        stream_calls: Mutex::new(Vec::new()),
    });
    let bytes = std::fs::read(
        std::env::var_os("MICROCRAB_CODING_WASM")
            .expect("MICROCRAB_CODING_WASM must point to the built coding component"),
    )
    .unwrap();
    let agent = WasmAgent::load_selected(
        &bytes,
        WasmLimits::default(),
        host.clone(),
        "coding",
        "plan",
    )
    .unwrap();
    let runtime = Runtime::new(
        agent
            .tools()
            .into_iter()
            .map(ToolRegistration::Wasm)
            .collect(),
        Arc::new(DenyAll),
    )
    .unwrap()
    .with_agent_binding(agent.lifecycle())
    .unwrap();
    let session = Session::builder(SearchTurns(Mutex::new(0)), runtime)
        .session_id("coding-layered-traversal")
        .host(host.clone())
        .agent(agent.agents()[0].clone())
        .build()
        .unwrap();
    session.select_mode("plan").await.unwrap();
    session.submit("list rust files").await.unwrap();
    session.submit("grep deep fn").await.unwrap();

    assert_eq!(
        host.sync_list_calls.load(Ordering::SeqCst),
        0,
        "Coding must use async list_stream instead of blocking sync FsApi::list"
    );
    {
        let recorded = host.stream_calls.lock().unwrap();
        assert!(!recorded.is_empty(), "expected list_stream wave calls");
        for call in recorded.iter() {
            assert_eq!(
                call.depth,
                Some(1),
                "every Coding list wave must request depth=1"
            );
            for p in &call.paths {
                assert!(
                    !p.starts_with("target")
                        && !p.starts_with(".git")
                        && !p.starts_with("sub/.git"),
                    "pruned directory {p:?} must never be re-expanded in subsequent waves"
                );
            }
        }
    }

    assert_eq!(
        session.state_handle().extract("glob_ignored"),
        Some(json!([
            ".git/",
            "drop.log",
            "sub/.git/",
            "sub/ignored.tmp",
            "target/"
        ]))
    );
    let refs = session.state_handle().list_references().unwrap();
    let doc_paths: Vec<&str> = refs.iter().map(|r| r.entry.id.as_str()).collect();
    assert!(!doc_paths.iter().any(|p| p.contains("target")));

    let glob_out: Value = session
        .messages()
        .into_iter()
        .find_map(|item| match item {
            ContentItem::Tool {
                call_id, content, ..
            } if call_id == "layered-glob" => Some(serde_json::from_str(&content).unwrap()),
            _ => None,
        })
        .unwrap();
    let matched_glob = glob_out.to_string();
    assert!(
        matched_glob.contains("deep.rs"),
        "glob missed deep.rs: {glob_out}"
    );
    assert!(
        !matched_glob.contains("item_00.rs"),
        "glob leaked target/: {glob_out}"
    );

    let grep_out: Value = session
        .messages()
        .into_iter()
        .find_map(|item| match item {
            ContentItem::Tool {
                call_id, content, ..
            } if call_id == "layered-grep" => Some(serde_json::from_str(&content).unwrap()),
            _ => None,
        })
        .unwrap();
    assert!(
        grep_out.to_string().contains("deep.rs"),
        "grep missed deep.rs: {grep_out}"
    );

    session.close().await.unwrap();
}
