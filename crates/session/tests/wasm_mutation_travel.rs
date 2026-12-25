#![cfg(feature = "wasm")]
//! Phase 2 runtime tests for mutation intent, checkpoint proof, host write fencing,
//! ambiguous recovery state, and explicit rejection of historical components.
use crate::typed_agent_fixture;
use microcrab_host_api::{
    CachePointRequest, FileCachePoint, FsApi, Host, HostAPI, HostInfo, NetApi, OpContext, Platform,
    ProcessApi, ReadOutput, ReadRequest, ShellApi, ToolError, WriteOutput, WriteRequest,
};
use microcrab_host_native::NativeHost;
use microcrab_protocol::{Response, ToolCall, Usage};
use microcrab_session::{
    Auditor, Client, Recover, Session, TravelOutcome, TravelPlan,
    context::{Content, ContentItem},
    policy::{PermissionConfig, SessionPermission},
    runtime::{
        Runtime, ToolRegistration, TurnOutcome,
        journal::{
            AgentMutationRecord, EvidenceRef, Journal, MemoryJournal, MutationDirection,
            NavigationBoundary, PendingMutationStatus,
        },
        tool::AllowTools,
        wasm::{WasmAgent, WasmLimits},
    },
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use tokio_util::sync::CancellationToken;

struct AuthorityHost(Arc<NativeHost>);
impl ProcessApi for AuthorityHost {}
impl ShellApi for AuthorityHost {}
#[async_trait::async_trait]
impl FsApi for AuthorityHost {
    async fn stat(
        &self,
        ctx: &OpContext,
        path: &std::path::Path,
    ) -> microcrab_host_api::types::Result<microcrab_host_api::filesystem::FileMeta> {
        self.0.stat(ctx, path).await
    }
    async fn list(
        &self,
        ctx: &OpContext,
        path: &std::path::Path,
        options: microcrab_host_api::filesystem::ListOptions,
    ) -> microcrab_host_api::types::Result<Vec<microcrab_host_api::filesystem::DirEntry>> {
        self.0.list(ctx, path, options).await
    }
    async fn open(
        &self,
        ctx: &OpContext,
        path: &std::path::Path,
        options: microcrab_host_api::filesystem::OpenOptions,
    ) -> microcrab_host_api::types::Result<microcrab_host_api::filesystem::FileHandle> {
        self.0.open(ctx, path, options).await
    }
    async fn read(
        &self,
        ctx: &OpContext,
        handle: microcrab_host_api::filesystem::FileHandle,
        offset: u64,
        len: usize,
    ) -> microcrab_host_api::types::Result<microcrab_host_api::Bytes> {
        FsApi::read(&*self.0, ctx, handle, offset, len).await
    }
    async fn write(
        &self,
        ctx: &OpContext,
        handle: microcrab_host_api::filesystem::FileHandle,
        offset: u64,
        data: microcrab_host_api::Bytes,
    ) -> microcrab_host_api::types::Result<usize> {
        FsApi::write(&*self.0, ctx, handle, offset, data).await
    }
    async fn fsync(
        &self,
        ctx: &OpContext,
        handle: microcrab_host_api::filesystem::FileHandle,
    ) -> microcrab_host_api::types::Result<()> {
        self.0.fsync(ctx, handle).await
    }
    async fn close(
        &self,
        ctx: &OpContext,
        handle: microcrab_host_api::filesystem::FileHandle,
    ) -> microcrab_host_api::types::Result<()> {
        self.0.close(ctx, handle).await
    }
    async fn mkdir(
        &self,
        ctx: &OpContext,
        path: &std::path::Path,
        recursive: bool,
    ) -> microcrab_host_api::types::Result<()> {
        self.0.mkdir(ctx, path, recursive).await
    }
    async fn rename(
        &self,
        ctx: &OpContext,
        from: &std::path::Path,
        to: &std::path::Path,
    ) -> microcrab_host_api::types::Result<()> {
        self.0.rename(ctx, from, to).await
    }
    async fn remove(
        &self,
        ctx: &OpContext,
        path: &std::path::Path,
        recursive: bool,
    ) -> microcrab_host_api::types::Result<()> {
        self.0.remove(ctx, path, recursive).await
    }
    async fn create_temp(
        &self,
        ctx: &OpContext,
        dir: &std::path::Path,
    ) -> microcrab_host_api::types::Result<(
        std::path::PathBuf,
        microcrab_host_api::filesystem::FileHandle,
    )> {
        self.0.create_temp(ctx, dir).await
    }
    async fn atomic_write(
        &self,
        ctx: &OpContext,
        path: &std::path::Path,
        data: microcrab_host_api::Bytes,
    ) -> microcrab_host_api::types::Result<()> {
        self.0.atomic_write(ctx, path, data).await
    }
}
impl NetApi for AuthorityHost {}
impl HostAPI for AuthorityHost {
    fn platform(&self) -> Platform {
        self.0.platform()
    }
    fn capabilities(&self) -> &microcrab_host_api::Capabilities {
        self.0.capabilities()
    }
    fn supports(&self, operation: &str) -> bool {
        !operation.starts_with("process.") && self.0.supports(operation)
    }
}

#[async_trait::async_trait]
impl Host for AuthorityHost {
    fn info(&self) -> Result<HostInfo, ToolError> {
        self.0.info()
    }
    fn file_version_authority(&self) -> Option<String> {
        Some("test-local-workspace".into())
    }
    fn tool_capabilities(&self) -> Vec<String> {
        self.0.tool_capabilities()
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
    async fn write(
        &self,
        request: WriteRequest,
        cancel: CancellationToken,
    ) -> Result<WriteOutput, ToolError> {
        Host::write(&*self.0, request, cancel).await
    }
    async fn cache_point(
        &self,
        request: CachePointRequest,
        cancel: CancellationToken,
    ) -> Result<FileCachePoint, ToolError> {
        self.0.cache_point(request, cancel).await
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
    async fn preflight_mutations(
        &self,
        mutations: Vec<microcrab_host_api::FileMutation>,
        cancel: CancellationToken,
    ) -> Result<Vec<microcrab_host_api::FileMutation>, ToolError> {
        self.0.preflight_mutations(mutations, cancel).await
    }
    async fn mutate(
        &self,
        mutation: microcrab_host_api::FileMutation,
        cancel: CancellationToken,
    ) -> Result<microcrab_host_api::MutationOutput, ToolError> {
        self.0.mutate(mutation, cancel).await
    }
}

#[derive(Default)]
struct ScriptedModel {
    calls: AtomicUsize,
    tool_name: String,
    tool_args: serde_json::Value,
    tool_outputs: Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl Client for ScriptedModel {
    async fn complete(
        &self,
        content: &Content,
        _: &dyn Auditor,
        _: &dyn microcrab_auditor::VariableView,
        _: CancellationToken,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        for item in &content.items {
            if let ContentItem::Tool { content, .. } = item {
                self.tool_outputs.lock().unwrap().push(content.clone());
            }
        }
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(Response {
            provider_metadata: None,
            content: "done".into(),
            tool_calls: if n == 0 {
                vec![ToolCall {
                    provider_metadata: None,
                    id: format!("call_{n}"),
                    name: self.tool_name.clone(),
                    arguments: self.tool_args.clone(),
                }]
            } else {
                vec![]
            },
            usage: Usage::default(),
        })
    }
}

const FS_IMPORT: &str = r#"
      (import "microcrab:host/types@0.2.0" (instance $types
        (type $category (enum "not-found" "permission" "timeout" "cancelled" "conflict" "unsupported" "io"))
        (export "error-category" (type $category_public (eq $category)))
        (type $error (record (field "category" $category_public) (field "retryable" bool) (field "message" string)))
        (export "host-error" (type (eq $error)))))
      (alias export $types "host-error" (type $host_error))
      (import "microcrab:host/fs@0.2.0" (instance $fs
        (alias outer 1 $host_error (type $error))
        (export "host-error" (type $error_public (eq $error)))
        (export "atomic-write" (func (param "path" string) (param "data" (list u8))
          (result (result (error $error_public)))))))
      (alias export $fs "atomic-write" (func $atomic_write))
"#;

fn component_with_travel(wat: &str, init: &str, travel_body: &str, catalog: &str) -> String {
    let mut text = typed_agent_fixture::resolved_text(wat, init, catalog, 0, true);
    let export = format!(
        r#"
      (type $mt_dir (enum "undo" "redo"))
      (type $mt_inv (record
        (field "epoch-id" u64)
        (field "turn-id" u64)
        (field "round-id" u64)
        (field "call-id" string)
        (field "tool-name" string)))
      (type $mt_ev (record (field "sha256" string) (field "length" u64)))
      (type $mt_req (record
        (field "direction" $mt_dir)
        (field "invocation" $mt_inv)
        (field "arguments-json" string)
        (field "result-json" string)
        (field "before-sha256" string)
        (field "after-sha256" string)
        (field "evidence" (list $mt_ev))))
      (type $mt_fail (record (field "code" string) (field "message" string)))
      (type $mt_result (result (error $mt_fail)))
      (core func $travel_return (canon task.return (result $mt_result)
        (memory (core memory $memory "memory")) string-encoding=utf8))
      (core module $travel_adapter
        (import "source" "memory" (memory 4))
        (import "source" "travel" (func $travel (param i32) (result i32)))
        (import "source" "return" (func $return (param i32 i32 i32 i32 i32)))
        (func (export "travel") (param $request i32)
          (local $result i32)
          local.get $request call $travel local.tee $result i32.load8_u
          local.get $result i32.load offset=4
          local.get $result i32.load offset=8
          local.get $result i32.load offset=12
          local.get $result i32.load offset=16
          call $return))
      (core instance $travel_source
        (export "memory" (memory $memory "memory"))
        (export "travel" (func $instance "{travel_body}"))
        (export "return" (func $travel_return)))
      (core instance $travel_adapter (instantiate $travel_adapter (with "source" (instance $travel_source))))
      (type $mt_func (func async (param "request" $mt_req) (result $mt_result)))
      (func $travel_mutation (type $mt_func)
        (canon lift (core func $travel_adapter "travel")
          (memory (core memory $memory "memory"))
          (realloc (core func $memory "realloc")) async))
      (instance $mt_inst
        (export "direction" (type $mt_dir))
        (export "invocation" (type $mt_inv))
        (export "evidence-reference" (type $mt_ev))
        (export "request" (type $mt_req))
        (export "failure" (type $mt_fail))
        (export "travel-mutation" (func $travel_mutation)))
      (export "microcrab:agent/mutation@0.13.0" (instance $mt_inst))
    )"#
    );
    text.pop();
    text.push_str(&export);
    text
}

fn mutation_component_wat() -> String {
    let catalog = json!([{
        "name": "mut-fixture",
        "modes": [{"name": "build", "role": "both"}],
        "variables": {"rules": [], "hints": []},
        "tools": [{"name": "mutate_file", "description": "test tool", "parameters": {"type": "object"}}]
    }])
    .to_string();
    let escaped_catalog: String = catalog.bytes().map(|b| format!("\\{b:02x}")).collect();

    let init_script = r#"mutation::init_seed(); "ok""#;
    let escaped_init: String = init_script.bytes().map(|b| format!("\\{b:02x}")).collect();

    let empty_sha = format!("{:x}", Sha256::digest(b""));
    let hello_sha = format!("{:x}", Sha256::digest(b"hello"));
    let register_script = format!(
        r#"mutation::register_intent(#{{ paths: ["note.txt"], before_sha256: "{empty_sha}", evidence: [] }}); "ok""#
    );
    let escaped_register: String = register_script
        .bytes()
        .map(|b| format!("\\{b:02x}"))
        .collect();

    let checkpoint_script = format!(
        r#"mutation::submit_checkpoint(#{{ before_sha256: "{empty_sha}", after_sha256: "{hello_sha}", controlled_updates: #{{ "note.txt": "{hello_sha}" }}, evidence: [] }}); "ok""#
    );
    let escaped_checkpoint: String = checkpoint_script
        .bytes()
        .map(|b| format!("\\{b:02x}"))
        .collect();

    let wat_base = format!(
        r#"(component
      (import "microcrab:host/host-info@0.2.0" (instance $host
        (type $code (enum "absent" "unavailable" "rejected" "cancelled"))
        (export "communication-error-code" (type $code_public (eq $code)))
        (type $error (record (field "code" $code_public) (field "message" string)))
        (export "communication-error" (type $error_public (eq $error)))
        (export "host-info" (func (result (result string (error $error_public)))))))
      (alias export $host "host-info" (func $host_info))
      (import "microcrab:session/session@0.6.0" (instance $session
        (type $err_code_raw (enum "absent" "unavailable" "denied" "invalid-argument" "limit" "cancelled" "script-error"))
        (export "error-code" (type $err_code (eq $err_code_raw)))
        (type $err_raw (record (field "code" $err_code) (field "message" string)))
        (export "session-error" (type $serr (eq $err_raw)))
        (export "eval-rhai" (func (param "script" string) (param "args-json" (option string)) (result (result string (error $serr)))))))
      (alias export $session "eval-rhai" (func $eval))
      {fs_import}

      (core module $storage
        (memory (export "memory") 4)
        (global $heap (mut i32) (i32.const 65536))
        (func (export "realloc") (param i32 i32 i32 i32) (result i32)
          (local $old i32)
          global.get $heap local.get 2 i32.const 1 i32.sub i32.add
          i32.const 0 local.get 2 i32.sub i32.and local.tee $old
          local.get 3 i32.add global.set $heap local.get $old))
      (core instance $memory (instantiate $storage))
      (core func $lower_info (canon lower (func $host_info)
        (memory (core memory $memory "memory")) (realloc (core func $memory "realloc"))))
      (core func $lower_eval (canon lower (func $eval)
        (memory (core memory $memory "memory")) (realloc (core func $memory "realloc"))))
      (core func $lower_write (canon lower (func $atomic_write)
        (memory (core memory $memory "memory")) (realloc (core func $memory "realloc"))))

      (core module $code
        (import "memory" "memory" (memory 4))
        (import "host" "info" (func $host_info (param i32)))
        (import "host" "eval" (func $eval (param i32 i32 i32 i32 i32 i32)))
        (import "host" "write" (func $write (param i32 i32 i32 i32 i32)))
        (data (i32.const 1024) "{escaped_catalog}")
        (data (i32.const 2048) "{escaped_init}")
        (data (i32.const 3072) "{escaped_register}")
        (data (i32.const 4096) "{escaped_checkpoint}")
        (data (i32.const 5120) "note.txt")
        (data (i32.const 5152) "hello")
        (data (i32.const 5184) "ok_written")
        (data (i32.const 5216) "write_rejected")
        (data (i32.const 5248) "no_intent")
        (data (i32.const 5280) "trap_after_write")
        (data (i32.const 5312) "ok_with_checkpoint")

        (func $contains (param $hay i32) (param $hlen i32) (param $needle i32) (param $nlen i32) (result i32)
          (local $i i32) (local $j i32)
          (local.set $i (i32.const 0))
          (block $not_found
            (loop $outer
              (br_if $not_found (i32.gt_u (i32.add (local.get $i) (local.get $nlen)) (local.get $hlen)))
              (local.set $j (i32.const 0))
              (block $mismatch
                (loop $inner
                  (if (i32.ge_u (local.get $j) (local.get $nlen))
                    (then (return (i32.const 1))))
                  (if (i32.ne
                        (i32.load8_u (i32.add (local.get $hay) (i32.add (local.get $i) (local.get $j))))
                        (i32.load8_u (i32.add (local.get $needle) (local.get $j))))
                    (then (br $mismatch)))
                  (local.set $j (i32.add (local.get $j) (i32.const 1)))
                  (br $inner)))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br $outer)))
          (i32.const 0))

        (func $ok (param $ptr i32) (param $len i32) (result i32)
          i32.const 0 i32.const 0 i32.store8
          i32.const 4 local.get $ptr i32.store
          i32.const 8 local.get $len i32.store
          i32.const 0)

        (func (export "describe") (param i32 i32) (result i32)
          i32.const 64 call $host_info
          i32.const 1024 i32.const {catalog_len} call $ok)

        (func (export "invoke") (param i32 i32 i32 i32 i32 i32) (result i32)
          ;; When name_len == 0, invoked from init() adapter to initialize mutation seed.
          (if (i32.eqz (local.get 3))
            (then
              i32.const 2048 i32.const {init_len} i32.const 0 i32.const 0 i32.const 0 i32.const 256 call $eval
              i32.const 256 i32.load8_u if unreachable end
              (return (call $ok (i32.const 5184) (i32.const 10)))))
          ;; mode = no_intent: try write without calling register_intent
          (if (call $contains (local.get 4) (local.get 5) (i32.const 5248) (i32.const 9))
            (then
              i32.const 5120 i32.const 8 i32.const 5152 i32.const 5 i32.const 256 call $write
              i32.const 256 i32.load8_u if
                (return (call $ok (i32.const 5216) (i32.const 14)))
              end
              unreachable))
          ;; Register intent
          i32.const 3072 i32.const {reg_len} i32.const 0 i32.const 0 i32.const 0 i32.const 256 call $eval
          i32.const 256 i32.load8_u if
            (return (call $ok (i32.load (i32.const 264)) (i32.load (i32.const 268))))
          end
          ;; Perform write
          i32.const 5120 i32.const 8 i32.const 5152 i32.const 5 i32.const 256 call $write
          i32.const 256 i32.load8_u if
            (return (call $ok (i32.load (i32.const 268)) (i32.load (i32.const 272))))
          end
          ;; mode = trap_after_write: trap after writing, before submit_checkpoint
          (if (call $contains (local.get 4) (local.get 5) (i32.const 5280) (i32.const 16))
            (then unreachable))
          ;; Submit checkpoint
          i32.const 4096 i32.const {cp_len} i32.const 0 i32.const 0 i32.const 0 i32.const 256 call $eval
          i32.const 256 i32.load8_u if
            (return (call $ok (i32.load (i32.const 264)) (i32.load (i32.const 268))))
          end
          i32.const 5184 i32.const 10 call $ok)

        (func (export "travel_ok") (param $req i32) (result i32)
          ;; Allocate 20-byte result<_, travel-failure> = Ok (tag 0)
          i32.const 16384 i32.const 0 i32.store8
          i32.const 16384))

      (core instance $functions
        (export "info" (func $lower_info))
        (export "eval" (func $lower_eval))
        (export "write" (func $lower_write)))
      (core instance $instance (instantiate $code
        (with "memory" (instance $memory)) (with "host" (instance $functions))))
      (func (export "describe") (param "host-info" string) (result (result string (error string)))
        (canon lift (core func $instance "describe") (memory (core memory $memory "memory"))
          (realloc (core func $memory "realloc"))))
      (func (export "invoke") (param "host-info" string) (param "name" string) (param "arguments" string)
        (result (result string (error string)))
        (canon lift (core func $instance "invoke") (memory (core memory $memory "memory"))
          (realloc (core func $memory "realloc")))))"#,
        fs_import = FS_IMPORT,
        catalog_len = catalog.len(),
        init_len = init_script.len(),
        reg_len = register_script.len(),
        cp_len = checkpoint_script.len(),
    );

    let init_body = typed_agent_fixture::READY_INIT_BODY.replace(
        "(local $result i32)",
        "(local $result i32) i32.const 0 i32.const 0 i32.const 0 i32.const 0 i32.const 0 i32.const 0 call $invoke drop",
    );
    component_with_travel(&wat_base, &init_body, "travel_ok", &catalog)
}

async fn run_mode(
    mode: &str,
) -> (
    tempfile::TempDir,
    Arc<RecordingMutationJournal>,
    String,
    Result<TurnOutcome, microcrab_session::Error>,
    Vec<String>,
) {
    let dir = tempfile::tempdir().unwrap();
    let journal = Arc::new(RecordingMutationJournal::new());
    let local = Arc::new(NativeHost::new_filesystem(dir.path(), Default::default()).unwrap());
    let host: Arc<dyn Host> = Arc::new(AuthorityHost(local));
    let bytes = wat::parse_str(mutation_component_wat()).unwrap();
    let agent = WasmAgent::load(&bytes, WasmLimits::default(), host.clone()).unwrap();
    let model = Arc::new(ScriptedModel {
        calls: AtomicUsize::new(0),
        tool_name: "mutate_file".into(),
        tool_args: json!({ "mode": mode }),
        tool_outputs: Mutex::new(Vec::new()),
    });
    let permission: Arc<dyn SessionPermission> = Arc::new(AllowTools::new(["mutate_file"]));
    let runtime = Runtime::new(
        agent
            .tools()
            .iter()
            .map(|t| ToolRegistration::Wasm(t.clone()))
            .collect(),
        permission.clone(),
    )
    .unwrap()
    .with_agent_binding(agent.lifecycle())
    .unwrap();
    let perms = PermissionConfig {
        overrides: permission.initial_overrides(),
        ..Default::default()
    };
    let session = Session::builder_arc(model.clone(), runtime)
        .session_id(format!("sess-mut-{mode}"))
        .journal_arc(journal.clone())
        .host(host)
        .agent(agent.agents()[0].clone())
        .permissions(perms)
        .build()
        .unwrap();
    session.start().await.unwrap();
    let res = session.submit("run").await;
    let outputs = model.tool_outputs.lock().unwrap().clone();
    let _ = session.close().await;
    (dir, journal, format!("sess-mut-{mode}"), res, outputs)
}

#[tokio::test]
async fn mutation_intent_gate_rejects_unregistered_writes_and_traps_mark_ambiguous() {
    // 1. Missing intent rejects Host text-write and leaves file absent.
    let (dir1, journal1, sid1, res1, outs1) = run_mode("no_intent").await;
    assert!(
        res1.is_ok(),
        "session should complete cleanly on rejected tool write: {res1:?}"
    );
    assert_eq!(outs1.len(), 1);
    assert!(
        outs1[0].contains("file mutation requires prior mutation::register_intent")
            && outs1[0].contains("permission_denied"),
        "unexpected rejection output: {:?}",
        outs1
    );
    assert!(!dir1.path().join("note.txt").exists());
    let ledger1 = journal1.load_mutation_ledger(&sid1).await.unwrap().unwrap();
    assert!(ledger1.seed.is_some());
    assert!(ledger1.in_flight.is_none());
    assert!(ledger1.settled_buffer.is_empty());

    // 2. Trap after write preserves PendingMutationStatus::Ambiguous in FileJournal.
    let (dir2, journal2, sid2, res2, outs2) = run_mode("trap_after_write").await;
    assert!(
        dir2.path().join("note.txt").exists(),
        "note.txt missing after trap_after_write: res2={res2:?}, outs2={outs2:?}, ledger2={:?}",
        journal2.load_mutation_ledger(&sid2).await
    );
    assert_eq!(
        std::fs::read_to_string(dir2.path().join("note.txt")).unwrap(),
        "hello"
    );
    let ledger2 = journal2.load_mutation_ledger(&sid2).await.unwrap().unwrap();
    let pending = ledger2
        .in_flight
        .expect("trapped write must preserve in_flight");
    assert!(matches!(
        pending.status,
        PendingMutationStatus::Ambiguous { .. }
    ));
    assert_eq!(pending.receipts.len(), 1);

    // 3. Intent + write + submit_checkpoint settles AgentMutationRecord and drains on commit.
    let (dir3, journal3, sid3, res3, outs3) = run_mode("ok_with_checkpoint").await;
    assert!(res3.is_ok(), "expected ok outcome: {res3:?}");
    assert_eq!(outs3, vec!["ok_written"]);
    assert_eq!(
        std::fs::read_to_string(dir3.path().join("note.txt")).unwrap(),
        "hello"
    );
    let ledger3 = journal3.load_mutation_ledger(&sid3).await.unwrap().unwrap();
    assert!(ledger3.in_flight.is_none());
    assert!(ledger3.controlled_state_ref.is_some());
    assert!(ledger3.settled_buffer.is_empty());
    let settled: Vec<AgentMutationRecord> = journal3
        .checkpoints
        .lock()
        .unwrap()
        .iter()
        .flat_map(|(_, muts)| muts.iter().cloned())
        .collect();
    assert_eq!(settled.len(), 1);
    let rec = &settled[0];
    assert_eq!(rec.before_sha256, format!("{:x}", Sha256::digest(b"")));
    assert_eq!(rec.after_sha256, format!("{:x}", Sha256::digest(b"hello")));
    assert_eq!(rec.receipts.len(), 1);
}

#[test]
fn historical_component_is_rejected_with_a_migration_diagnostic() {
    let dir = tempfile::tempdir().unwrap();
    let host = Arc::new(NativeHost::new_filesystem(dir.path(), Default::default()).unwrap());
    let wat = mutation_component_wat().replacen(
        "microcrab:host/host-info@0.2.0",
        "microcrab:agent/host-info@0.9.0",
        1,
    );
    let bytes = wat::parse_str(wat).unwrap();
    let error = WasmAgent::load(&bytes, WasmLimits::default(), host)
        .err()
        .expect("the retired Agent ABI must be rejected");
    assert!(error.to_string().contains("must be migrated explicitly"));
}

struct RecordingMutationJournal {
    inner: MemoryJournal,
    checkpoints: Mutex<Vec<(Recover, Vec<AgentMutationRecord>)>>,
    recovered_heads: Mutex<Vec<Recover>>,
}

impl RecordingMutationJournal {
    fn new() -> Self {
        Self {
            inner: MemoryJournal::default(),
            checkpoints: Mutex::new(Vec::new()),
            recovered_heads: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait::async_trait]
impl Journal for RecordingMutationJournal {
    fn supports_file_versions(&self) -> bool {
        self.inner.supports_file_versions()
    }
    async fn load_file_versions(
        &self,
        session: &str,
    ) -> Result<Option<microcrab_session::runtime::journal::FileVersions>, microcrab_session::Error>
    {
        self.inner.load_file_versions(session).await
    }
    async fn commit_file_versions(
        &self,
        session: &str,
        versions: microcrab_session::runtime::journal::FileVersions,
    ) -> Result<(), microcrab_session::Error> {
        self.inner.commit_file_versions(session, versions).await
    }
    fn supports_mutations(&self) -> bool {
        self.inner.supports_mutations()
    }
    async fn load_mutation_ledger(
        &self,
        session: &str,
    ) -> Result<Option<microcrab_session::runtime::journal::MutationLedger>, microcrab_session::Error>
    {
        self.inner.load_mutation_ledger(session).await
    }
    async fn commit_mutation_ledger(
        &self,
        session: &str,
        ledger: microcrab_session::runtime::journal::MutationLedger,
    ) -> Result<(), microcrab_session::Error> {
        self.inner.commit_mutation_ledger(session, ledger).await
    }
    async fn reserve_evidence(
        &self,
        session: &str,
        bytes: u64,
    ) -> Result<(), microcrab_session::Error> {
        self.inner.reserve_evidence(session, bytes).await
    }
    async fn put_evidence(
        &self,
        session: &str,
        data: Vec<u8>,
    ) -> Result<EvidenceRef, microcrab_session::Error> {
        self.inner.put_evidence(session, data).await
    }
    async fn get_evidence(
        &self,
        session: &str,
        sha256: &str,
    ) -> Result<Vec<u8>, microcrab_session::Error> {
        self.inner.get_evidence(session, sha256).await
    }
    async fn verify_evidence(
        &self,
        session: &str,
        refs: &[EvidenceRef],
    ) -> Result<(), microcrab_session::Error> {
        self.inner.verify_evidence(session, refs).await
    }
    async fn commit(&self, recover: Recover) -> Result<(), microcrab_session::Error> {
        self.inner.commit(recover.clone()).await?;
        self.checkpoints.lock().unwrap().push((recover, Vec::new()));
        Ok(())
    }
    async fn commit_boundary(
        &self,
        recover: Recover,
        boundary: NavigationBoundary,
    ) -> Result<(), microcrab_session::Error> {
        self.inner
            .commit_boundary(recover.clone(), boundary)
            .await?;
        self.checkpoints.lock().unwrap().push((recover, Vec::new()));
        Ok(())
    }
    async fn commit_with_mutations(
        &self,
        recover: Recover,
        boundary: Option<NavigationBoundary>,
        mutations: Vec<AgentMutationRecord>,
    ) -> Result<(), microcrab_session::Error> {
        self.inner
            .commit_with_mutations(recover.clone(), boundary, mutations.clone())
            .await?;
        self.checkpoints.lock().unwrap().push((recover, mutations));
        Ok(())
    }
    async fn has_selected_history(&self) -> bool {
        self.inner.has_selected_history().await
    }
    async fn recovered(&self, recover: Recover) -> Result<(), microcrab_session::Error> {
        self.inner.recovered(recover.clone()).await?;
        self.recovered_heads.lock().unwrap().push(recover);
        Ok(())
    }
}

struct MultiTurnToolModel {
    next_call: Mutex<Option<(&'static str, serde_json::Value)>>,
    outputs: Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl Client for MultiTurnToolModel {
    async fn complete(
        &self,
        content: &Content,
        _: &dyn Auditor,
        _: &dyn microcrab_auditor::VariableView,
        _: CancellationToken,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        for item in &content.items {
            if let ContentItem::Tool { content, .. } = item {
                self.outputs.lock().unwrap().push(content.clone());
            }
        }
        let next = self.next_call.lock().unwrap().take();
        Ok(Response {
            provider_metadata: None,
            content: "ok".into(),
            tool_calls: match next {
                Some((id, args)) => vec![ToolCall {
                    provider_metadata: None,
                    id: id.into(),
                    name: "mutate_file".into(),
                    arguments: args,
                }],
                None => vec![],
            },
            usage: Usage::default(),
        })
    }
}

fn travel_test_component_bytes() -> Vec<u8> {
    let catalog = json!([{
        "name": "mut-travel-fixture",
        "modes": [{"name": "build", "role": "both"}],
        "variables": {"rules": [], "hints": []},
        "tools": [{"name": "mutate_file", "description": "test tool", "parameters": {"type": "object"}}]
    }])
    .to_string();
    let esc = |s: &str| -> String { s.bytes().map(|b| format!("\\{b:02x}")).collect() };

    let init_s = r#"mutation::init_seed(); "ok""#;
    let empty_sha = format!("{:x}", Sha256::digest(b""));
    let hello_sha = format!("{:x}", Sha256::digest(b"hello"));
    let world_sha = format!("{:x}", Sha256::digest(b"world"));
    let dirty_sha = format!("{:x}", Sha256::digest(b"dirty"));

    // Invoke step 1: empty -> hello
    let s1_pre = format!(
        r#"mutation::register_intent(#{{ paths: ["note.txt"], before_sha256: "{empty_sha}", evidence: [] }}); "ok""#
    );
    let s1_post = format!(
        r#"mutation::submit_checkpoint(#{{ before_sha256: "{empty_sha}", after_sha256: "{hello_sha}", controlled_updates: #{{ "note.txt": "{hello_sha}" }}, evidence: [] }}); "ok""#
    );
    // Invoke step 2: hello -> world (used for both step2 and trap_undo forward)
    let s2_pre = format!(
        r#"mutation::register_intent(#{{ paths: ["note.txt"], before_sha256: "{hello_sha}", evidence: [] }}); "ok""#
    );
    let s2_post = format!(
        r#"mutation::submit_checkpoint(#{{ before_sha256: "{hello_sha}", after_sha256: "{world_sha}", controlled_updates: #{{ "note.txt": "{world_sha}" }}, evidence: [] }}); "ok""#
    );

    // Travel pre/post scripts (verify observe_path BEFORE registering intent!)
    // step1 undo: hello -> empty
    let t_s1_u_pre = format!(
        r#"let p = mutation::observe_path("note.txt"); if p.version != "{hello_sha}" {{ throw "drift"; }} mutation::register_intent(#{{ paths: ["note.txt"], before_sha256: "{hello_sha}", evidence: [] }}); "ok""#
    );
    let t_s1_u_post = format!(
        r#"mutation::submit_checkpoint(#{{ before_sha256: "{hello_sha}", after_sha256: "{empty_sha}", controlled_updates: #{{ "note.txt": "{empty_sha}" }}, evidence: [] }}); "ok""#
    );
    // step1 redo: empty -> hello
    let t_s1_r_pre = format!(
        r#"let p = mutation::observe_path("note.txt"); if p.version != "{empty_sha}" {{ throw "drift"; }} mutation::register_intent(#{{ paths: ["note.txt"], before_sha256: "{empty_sha}", evidence: [] }}); "ok""#
    );
    // step2 undo: world -> hello
    let t_s2_u_pre = format!(
        r#"let p = mutation::observe_path("note.txt"); if p.version != "{world_sha}" {{ throw "drift"; }} mutation::register_intent(#{{ paths: ["note.txt"], before_sha256: "{world_sha}", evidence: [] }}); "ok""#
    );
    let t_s2_u_post = format!(
        r#"mutation::submit_checkpoint(#{{ before_sha256: "{world_sha}", after_sha256: "{hello_sha}", controlled_updates: #{{ "note.txt": "{hello_sha}" }}, evidence: [] }}); "ok""#
    );
    // step2 redo: hello -> world uses s2_pre_check
    let t_s2_r_pre = format!(
        r#"let p = mutation::observe_path("note.txt"); if p.version != "{hello_sha}" {{ throw "drift"; }} mutation::register_intent(#{{ paths: ["note.txt"], before_sha256: "{hello_sha}", evidence: [] }}); "ok""#
    );
    // trap_undo undo: registers intent (world), writes dirty, traps before submit_checkpoint!
    let t_trap_pre = format!(
        r#"mutation::register_intent(#{{ paths: ["note.txt"], before_sha256: "{world_sha}", evidence: [] }}); "ok""#
    );

    let data_table: [(&str, u32); 19] = [
        (&catalog, 1024),
        (init_s, 2048),
        (&s1_pre, 3072),
        (&s1_post, 4096),
        (&s2_pre, 5120),
        (&s2_post, 6144),
        (&t_s1_u_pre, 7168),
        (&t_s1_u_post, 8192),
        (&t_s1_r_pre, 9216),
        (&t_s2_u_pre, 10240),
        (&t_s2_u_post, 11264),
        (&t_s2_r_pre, 12288),
        (&t_trap_pre, 13312),
        (&empty_sha, 14336),
        (&hello_sha, 14464),
        (&world_sha, 14592),
        (&dirty_sha, 14720),
        ("drift", 14848),
        ("live file content drifted", 14864),
    ];
    let mut data_wat = String::new();
    for (s, off) in data_table {
        data_wat.push_str(&format!(
            "        (data (i32.const {off}) \"{}\")\n",
            esc(s)
        ));
    }

    let wat_base = format!(
        r#"(component
      (import "microcrab:host/host-info@0.2.0" (instance $host
        (type $code (enum "absent" "unavailable" "rejected" "cancelled"))
        (export "communication-error-code" (type $code_public (eq $code)))
        (type $error (record (field "code" $code_public) (field "message" string)))
        (export "communication-error" (type $error_public (eq $error)))
        (export "host-info" (func (result (result string (error $error_public)))))))
      (alias export $host "host-info" (func $host_info))
      (import "microcrab:session/session@0.6.0" (instance $session
        (type $err_code_raw (enum "absent" "unavailable" "denied" "invalid-argument" "limit" "cancelled" "script-error"))
        (export "error-code" (type $err_code (eq $err_code_raw)))
        (type $err_raw (record (field "code" $err_code) (field "message" string)))
        (export "session-error" (type $serr (eq $err_raw)))
        (export "eval-rhai" (func (param "script" string) (param "args-json" (option string)) (result (result string (error $serr)))))))
      (alias export $session "eval-rhai" (func $eval))
      {fs_import}

      (core module $storage
        (memory (export "memory") 4)
        (global $heap (mut i32) (i32.const 65536))
        (func (export "realloc") (param i32 i32 i32 i32) (result i32)
          (local $old i32)
          global.get $heap local.get 2 i32.const 1 i32.sub i32.add
          i32.const 0 local.get 2 i32.sub i32.and local.tee $old
          local.get 3 i32.add global.set $heap local.get $old))
      (core instance $memory (instantiate $storage))
      (core func $lower_info (canon lower (func $host_info)
        (memory (core memory $memory "memory")) (realloc (core func $memory "realloc"))))
      (core func $lower_eval (canon lower (func $eval)
        (memory (core memory $memory "memory")) (realloc (core func $memory "realloc"))))
      (core func $lower_write (canon lower (func $atomic_write)
        (memory (core memory $memory "memory")) (realloc (core func $memory "realloc"))))

      (core module $code
        (import "memory" "memory" (memory 4))
        (import "host" "info" (func $host_info (param i32)))
        (import "host" "eval" (func $eval (param i32 i32 i32 i32 i32 i32)))
        (import "host" "write" (func $write (param i32 i32 i32 i32 i32)))
{data_wat}
        (data (i32.const 14912) "note.txt")
        (data (i32.const 14944) "hello")
        (data (i32.const 14976) "world")
        (data (i32.const 15008) "dirty")
        (data (i32.const 15040) "step1")
        (data (i32.const 15072) "step2")
        (data (i32.const 15104) "trap_undo")
        (data (i32.const 15136) "ok")

        (func $contains (param $hay i32) (param $hlen i32) (param $needle i32) (param $nlen i32) (result i32)
          (local $i i32) (local $j i32)
          (local.set $i (i32.const 0))
          (block $not_found
            (loop $outer
              (br_if $not_found (i32.gt_u (i32.add (local.get $i) (local.get $nlen)) (local.get $hlen)))
              (local.set $j (i32.const 0))
              (block $mismatch
                (loop $inner
                  (if (i32.ge_u (local.get $j) (local.get $nlen))
                    (then (return (i32.const 1))))
                  (if (i32.ne
                        (i32.load8_u (i32.add (local.get $hay) (i32.add (local.get $i) (local.get $j))))
                        (i32.load8_u (i32.add (local.get $needle) (local.get $j))))
                    (then (br $mismatch)))
                  (local.set $j (i32.add (local.get $j) (i32.const 1)))
                  (br $inner)))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br $outer)))
          (i32.const 0))

        (func $ok (param $ptr i32) (param $len i32) (result i32)
          i32.const 0 i32.const 0 i32.store8
          i32.const 4 local.get $ptr i32.store
          i32.const 8 local.get $len i32.store
          i32.const 0)

        (func $run_eval (param $ptr i32) (param $len i32) (result i32)
          local.get $ptr local.get $len i32.const 0 i32.const 0 i32.const 0 i32.const 256 call $eval
          i32.const 256 i32.load8_u)

        (func $travel_ok_res (result i32)
          i32.const 16384 i32.const 0 i32.store8
          i32.const 16384)

        (func $travel_fail_res (param $cptr i32) (param $clen i32) (param $mptr i32) (param $mlen i32) (result i32)
          i32.const 16384 i32.const 1 i32.store8
          i32.const 16388 local.get $cptr i32.store
          i32.const 16392 local.get $clen i32.store
          i32.const 16396 local.get $mptr i32.store
          i32.const 16400 local.get $mlen i32.store
          i32.const 16384)

        (func (export "describe") (param i32 i32) (result i32)
          i32.const 64 call $host_info
          i32.const 1024 i32.const {cat_len} call $ok)

        (func (export "invoke") (param i32 i32 i32 i32 i32 i32) (result i32)
          (if (i32.eqz (local.get 3))
            (then
              (if (call $run_eval (i32.const 2048) (i32.const {init_len})) (then unreachable))
              (return (call $ok (i32.const 15136) (i32.const 2)))))
          (if (call $contains (local.get 4) (local.get 5) (i32.const 15040) (i32.const 5))
            (then
              (if (call $run_eval (i32.const 3072) (i32.const {s1_pre_len})) (then unreachable))
              ;; Write "hello" under the registered intent.
              i32.const 14912 i32.const 8 i32.const 14944 i32.const 5 i32.const 256 call $write
              i32.const 256 i32.load8_u if unreachable end
              (if (call $run_eval (i32.const 4096) (i32.const {s1_post_len})) (then unreachable))
              (return (call $ok (i32.const 15136) (i32.const 2)))))
          ;; step2 or trap_undo: hello -> world
          (if (call $run_eval (i32.const 5120) (i32.const {s2_pre_len})) (then unreachable))
          i32.const 14912 i32.const 8 i32.const 14976 i32.const 5 i32.const 256 call $write
          i32.const 256 i32.load8_u if unreachable end
          (if (call $run_eval (i32.const 6144) (i32.const {s2_post_len})) (then unreachable))
          (return (call $ok (i32.const 15136) (i32.const 2))))

        (func (export "travel_exec") (param $req i32) (result i32)
          (local $dir i32) (local $aptr i32) (local $alen i32)
          (local.set $dir (i32.load8_u (local.get $req)))
          (local.set $aptr (i32.load (i32.add (local.get $req) (i32.const 48))))
          (local.set $alen (i32.load (i32.add (local.get $req) (i32.const 52))))
          ;; mode: trap_undo (only fails on undo = 0)
          (if (i32.and (i32.eqz (local.get $dir)) (call $contains (local.get $aptr) (local.get $alen) (i32.const 15104) (i32.const 9)))
            (then
              (if (call $run_eval (i32.const 13312) (i32.const {t_trap_len})) (then unreachable))
              i32.const 14912 i32.const 8 i32.const 15008 i32.const 5 i32.const 256 call $write
              i32.const 256 i32.load8_u if unreachable end
              unreachable))
          ;; mode: step1
          (if (call $contains (local.get $aptr) (local.get $alen) (i32.const 15040) (i32.const 5))
            (then
              (if (i32.eqz (local.get $dir))
                (then
                  ;; Undo step1: hello -> ""
                  (if (call $run_eval (i32.const 7168) (i32.const {t_s1_u_pre_len}))
                    (then (return (call $travel_fail_res (i32.const 14848) (i32.const 5) (i32.const 14864) (i32.const 25)))))
                  i32.const 14912 i32.const 8 i32.const 14944 i32.const 0 i32.const 256 call $write
                  i32.const 256 i32.load8_u if (return (call $travel_fail_res (i32.const 14848) (i32.const 5) (i32.const 14864) (i32.const 25))) end
                  (if (call $run_eval (i32.const 8192) (i32.const {t_s1_u_post_len})) (then unreachable))
                  (return (call $travel_ok_res)))
                (else
                  ;; Redo step1: "" -> hello
                  (if (call $run_eval (i32.const 9216) (i32.const {t_s1_r_pre_len}))
                    (then (return (call $travel_fail_res (i32.const 14848) (i32.const 5) (i32.const 14864) (i32.const 25)))))
                  i32.const 14912 i32.const 8 i32.const 14944 i32.const 5 i32.const 256 call $write
                  i32.const 256 i32.load8_u if (return (call $travel_fail_res (i32.const 14848) (i32.const 5) (i32.const 14864) (i32.const 25))) end
                  (if (call $run_eval (i32.const 4096) (i32.const {s1_post_len})) (then unreachable))
                  (return (call $travel_ok_res))))))
          ;; mode: step2
          (if (i32.eqz (local.get $dir))
            (then
              ;; Undo step2: world -> hello
              (if (call $run_eval (i32.const 10240) (i32.const {t_s2_u_pre_len}))
                (then (return (call $travel_fail_res (i32.const 14848) (i32.const 5) (i32.const 14864) (i32.const 25)))))
              i32.const 14912 i32.const 8 i32.const 14944 i32.const 5 i32.const 256 call $write
              i32.const 256 i32.load8_u if (return (call $travel_fail_res (i32.const 14848) (i32.const 5) (i32.const 14864) (i32.const 25))) end
              (if (call $run_eval (i32.const 11264) (i32.const {t_s2_u_post_len})) (then unreachable))
              (return (call $travel_ok_res)))
            (else
              ;; Redo step2: hello -> world
              (if (call $run_eval (i32.const 12288) (i32.const {t_s2_r_pre_len}))
                (then (return (call $travel_fail_res (i32.const 14848) (i32.const 5) (i32.const 14864) (i32.const 25)))))
              i32.const 14912 i32.const 8 i32.const 14976 i32.const 5 i32.const 256 call $write
              i32.const 256 i32.load8_u if (return (call $travel_fail_res (i32.const 14848) (i32.const 5) (i32.const 14864) (i32.const 25))) end
              (if (call $run_eval (i32.const 6144) (i32.const {s2_post_len})) (then unreachable))
              (return (call $travel_ok_res))))
          unreachable))

      (core instance $functions
        (export "info" (func $lower_info))
        (export "eval" (func $lower_eval))
        (export "write" (func $lower_write)))
      (core instance $instance (instantiate $code
        (with "memory" (instance $memory)) (with "host" (instance $functions))))
      (func (export "describe") (param "host-info" string) (result (result string (error string)))
        (canon lift (core func $instance "describe") (memory (core memory $memory "memory"))
          (realloc (core func $memory "realloc"))))
      (func (export "invoke") (param "host-info" string) (param "name" string) (param "arguments" string)
        (result (result string (error string)))
        (canon lift (core func $instance "invoke") (memory (core memory $memory "memory"))
          (realloc (core func $memory "realloc")))))"#,
        fs_import = FS_IMPORT,
        cat_len = catalog.len(),
        init_len = init_s.len(),
        s1_pre_len = s1_pre.len(),
        s1_post_len = s1_post.len(),
        s2_pre_len = s2_pre.len(),
        s2_post_len = s2_post.len(),
        t_s1_u_pre_len = t_s1_u_pre.len(),
        t_s1_u_post_len = t_s1_u_post.len(),
        t_s1_r_pre_len = t_s1_r_pre.len(),
        t_s2_u_pre_len = t_s2_u_pre.len(),
        t_s2_u_post_len = t_s2_u_post.len(),
        t_s2_r_pre_len = t_s2_r_pre.len(),
        t_trap_len = t_trap_pre.len(),
    );

    let init_body = typed_agent_fixture::READY_INIT_BODY.replace(
        "(local $result i32)",
        "(local $result i32) i32.const 0 i32.const 0 i32.const 0 i32.const 0 i32.const 0 i32.const 0 call $invoke drop",
    );
    wat::parse_str(component_with_travel(
        &wat_base,
        &init_body,
        "travel_exec",
        &catalog,
    ))
    .unwrap()
}

fn hex_head(tag: &str) -> String {
    format!("{:x}", Sha256::digest(tag.as_bytes()))
}

fn setup_travel_session(
    session_id: &str,
    dir: &std::path::Path,
    journal: Arc<RecordingMutationJournal>,
    model: Arc<MultiTurnToolModel>,
    bytes: &[u8],
) -> Session {
    let local = Arc::new(NativeHost::new_filesystem(dir, Default::default()).unwrap());
    let host: Arc<dyn Host> = Arc::new(AuthorityHost(local));
    let agent = WasmAgent::load(bytes, WasmLimits::default(), host.clone()).unwrap();
    let permission: Arc<dyn SessionPermission> = Arc::new(AllowTools::new(["mutate_file"]));
    let runtime = Runtime::new(
        agent
            .tools()
            .iter()
            .map(|t| ToolRegistration::Wasm(t.clone()))
            .collect(),
        permission.clone(),
    )
    .unwrap()
    .with_agent_binding(agent.lifecycle())
    .unwrap();
    let perms = PermissionConfig {
        overrides: permission.initial_overrides(),
        ..Default::default()
    };
    Session::builder_arc(model, runtime)
        .session_id(session_id)
        .journal_arc(journal)
        .host(host)
        .agent(agent.agents()[0].clone())
        .permissions(perms)
        .build()
        .unwrap()
}

fn initial_published_checkpoint(checkpoints: &[(Recover, Vec<AgentMutationRecord>)]) -> Recover {
    checkpoints
        .iter()
        .find(|(rec, _)| {
            rec.state.agent_startup() == microcrab_session::state::AgentStartup::Published
        })
        .expect("initial Published checkpoint")
        .0
        .clone()
}

#[tokio::test]
async fn joint_travel_undo_redo_and_cold_recovery_on_session() {
    let dir = tempfile::tempdir().unwrap();
    let journal = Arc::new(RecordingMutationJournal::new());
    let model = Arc::new(MultiTurnToolModel {
        next_call: Mutex::new(None),
        outputs: Mutex::new(Vec::new()),
    });
    let bytes = travel_test_component_bytes();
    let session = setup_travel_session(
        "sess-joint-travel",
        dir.path(),
        journal.clone(),
        model.clone(),
        &bytes,
    );
    session.start().await.unwrap();

    // Turn 1: empty -> hello
    *model.next_call.lock().unwrap() = Some(("c1", json!({ "mode": "step1" })));
    session.submit("write step1").await.unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.path().join("note.txt")).unwrap(),
        "hello"
    );

    // Turn 2: hello -> world
    *model.next_call.lock().unwrap() = Some(("c2", json!({ "mode": "step2" })));
    session.submit("write step2").await.unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.path().join("note.txt")).unwrap(),
        "world"
    );

    let ledger = journal
        .load_mutation_ledger("sess-joint-travel")
        .await
        .unwrap()
        .unwrap();
    assert!(
        ledger.settled_buffer.is_empty(),
        "checkpoint must drain settled_buffer"
    );
    assert!(ledger.seed.is_some());

    let checkpoints = journal.checkpoints.lock().unwrap().clone();
    let mut muts: Vec<AgentMutationRecord> = Vec::new();
    let mut turn1_recover: Option<Recover> = None;
    let mut turn2_recover: Option<Recover> = None;
    let mut step1_idx = None;
    let mut step2_idx = None;
    for (rec, batch) in &checkpoints {
        if let Some(m) = batch.first() {
            if m.invocation.call_id == "c1" {
                step1_idx = Some(muts.len());
                muts.push(m.clone());
            } else if m.invocation.call_id == "c2" {
                step2_idx = Some(muts.len());
                muts.push(m.clone());
            }
        }
        if rec.state.agent_seed().is_some() && muts.len() == 1 && turn1_recover.is_none() {
            turn1_recover = Some(rec.clone());
        }
        if muts.len() == 2 {
            turn2_recover = Some(rec.clone());
        }
    }
    let m1 = muts[step1_idx.unwrap()].clone();
    let m2 = muts[step2_idx.unwrap()].clone();
    let r_init = initial_published_checkpoint(&checkpoints);
    let r_turn2 = turn2_recover.unwrap();
    assert_eq!(r_turn2.state.agent_seed(), ledger.seed.as_deref());

    // Undo both steps (world -> hello -> empty)
    let out_undo = session
        .recover_with_travel(
            TravelPlan {
                operation_id: "op-undo-all".into(),
                recover: r_init.clone(),
                direction: MutationDirection::Undo,
                expected_head: hex_head("h2"),
                target_head: hex_head("h0"),
                mutations: vec![m1.clone(), m2.clone()],
                crosses_barrier: false,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(out_undo, TravelOutcome::Committed);
    assert_eq!(
        std::fs::read_to_string(dir.path().join("note.txt")).unwrap(),
        ""
    );
    assert_eq!(journal.recovered_heads.lock().unwrap().len(), 1);

    // Redo both steps (empty -> hello -> world)
    let out_redo = session
        .recover_with_travel(
            TravelPlan {
                operation_id: "op-redo-all".into(),
                recover: r_turn2.clone(),
                direction: MutationDirection::Redo,
                expected_head: hex_head("h0"),
                target_head: hex_head("h2"),
                mutations: vec![m1.clone(), m2.clone()],
                crosses_barrier: false,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(out_redo, TravelOutcome::Committed);
    assert_eq!(
        std::fs::read_to_string(dir.path().join("note.txt")).unwrap(),
        "world"
    );
    session.close().await.unwrap();

    // Cold recovery: Session::restore WITHOUT init re-running can still travel via ephemeral WASM!
    let local2 = Arc::new(NativeHost::new_filesystem(dir.path(), Default::default()).unwrap());
    let host2: Arc<dyn Host> = Arc::new(AuthorityHost(local2));
    let agent2 = WasmAgent::load(&bytes, WasmLimits::default(), host2.clone()).unwrap();
    let permission2: Arc<dyn SessionPermission> = Arc::new(AllowTools::new(["mutate_file"]));
    let runtime2 = Runtime::new(
        agent2
            .tools()
            .iter()
            .map(|t| ToolRegistration::Wasm(t.clone()))
            .collect(),
        permission2.clone(),
    )
    .unwrap()
    .with_agent_binding(agent2.lifecycle())
    .unwrap();
    let builder2 = Session::builder_arc(model, runtime2)
        .session_id("sess-joint-travel")
        .journal_arc(journal.clone())
        .host(host2)
        .agent(agent2.agents()[0].clone())
        .permissions(PermissionConfig {
            overrides: permission2.initial_overrides(),
            ..Default::default()
        });
    let session2 = Session::restore(builder2, r_turn2).await.unwrap();
    let cold_undo = session2
        .recover_with_travel(
            TravelPlan {
                operation_id: "op-cold-undo".into(),
                recover: r_init,
                direction: MutationDirection::Undo,
                expected_head: hex_head("h2"),
                target_head: hex_head("h0"),
                mutations: vec![m1, m2],
                crosses_barrier: false,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(cold_undo, TravelOutcome::Committed);
    assert_eq!(
        std::fs::read_to_string(dir.path().join("note.txt")).unwrap(),
        ""
    );
    session2.close().await.unwrap();
}

#[tokio::test]
async fn joint_travel_rejects_pre_effect_and_compensates_mid_travel_failure() {
    let dir = tempfile::tempdir().unwrap();
    let journal = Arc::new(RecordingMutationJournal::new());
    let model = Arc::new(MultiTurnToolModel {
        next_call: Mutex::new(None),
        outputs: Mutex::new(Vec::new()),
    });
    let bytes = travel_test_component_bytes();
    let session = setup_travel_session(
        "sess-comp-travel",
        dir.path(),
        journal.clone(),
        model.clone(),
        &bytes,
    );
    session.start().await.unwrap();

    *model.next_call.lock().unwrap() = Some(("c1", json!({ "mode": "step1" })));
    session.submit("s1").await.unwrap();
    *model.next_call.lock().unwrap() = Some(("c2", json!({ "mode": "step2" })));
    session.submit("s2").await.unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.path().join("note.txt")).unwrap(),
        "world"
    );

    let checkpoints = journal.checkpoints.lock().unwrap().clone();
    let r_init = initial_published_checkpoint(&checkpoints);
    let muts: Vec<AgentMutationRecord> = checkpoints
        .iter()
        .flat_map(|(_, b)| b.iter().cloned())
        .collect();
    let m1 = muts[0].clone();
    let m2 = muts[1].clone();

    // 1. Pre-effect rejection on external edit: zero disk writes, authoritative HEAD untouched.
    std::fs::write(dir.path().join("note.txt"), "external-edit").unwrap();
    let pre_err = session
        .recover_with_travel(
            TravelPlan {
                operation_id: "op-pre-fail".into(),
                recover: r_init.clone(),
                direction: MutationDirection::Undo,
                expected_head: hex_head("h2"),
                target_head: hex_head("h0"),
                mutations: vec![m1.clone(), m2.clone()],
                crosses_barrier: false,
            },
            None,
        )
        .await
        .unwrap();
    assert!(
        matches!(pre_err, TravelOutcome::RejectedPreEffect { .. }),
        "{pre_err:?}"
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("note.txt")).unwrap(),
        "external-edit"
    );

    // Restore clean "world", then cause step 2 of Undo (m1) to reject cleanly BEFORE writing
    // by corrupting m1.before_sha256 / using a tampered copy that still passes validate()!
    // Wait: m1 with arguments calling "step1" checks observe_path == hello_sha, EXCEPT let's alter
    // m1.invocation / after_sha256? No, chain check runs pre-effect! Instead test mid-travel
    // rejection by giving m1 arguments `"mode": "step2"` so step2-undo runs first (world -> hello),
    // then m1 runs step2-undo expecting "world" on disk when disk actually has "hello" -> fails cleanly pre-write!
    std::fs::write(dir.path().join("note.txt"), "world").unwrap();
    let mut mismatched_m1 = m1.clone();
    mismatched_m1.arguments_json = json!({ "mode": "step2" }).to_string();
    let comp_out = session
        .recover_with_travel(
            TravelPlan {
                operation_id: "op-mid-comp".into(),
                recover: r_init.clone(),
                direction: MutationDirection::Undo,
                expected_head: hex_head("h2"),
                target_head: hex_head("h0"),
                mutations: vec![mismatched_m1, m2],
                crosses_barrier: false,
            },
            None,
        )
        .await
        .unwrap();
    assert!(
        matches!(comp_out, TravelOutcome::RejectedCompensated { .. }),
        "expected RejectedCompensated, got {comp_out:?}"
    );
    // Compensation restored note.txt back to "world" and did not set travel_failure.
    assert_eq!(
        std::fs::read_to_string(dir.path().join("note.txt")).unwrap(),
        "world"
    );
    let ledger = journal
        .load_mutation_ledger("sess-comp-travel")
        .await
        .unwrap()
        .unwrap();
    assert!(ledger.travel_failure.is_none());
    assert!(journal.recovered_heads.lock().unwrap().is_empty());
    session.close().await.unwrap();
}

#[tokio::test]
async fn joint_travel_failed_unverified_fences_history_until_successor_branch_sets_barrier() {
    let dir = tempfile::tempdir().unwrap();
    let journal = Arc::new(RecordingMutationJournal::new());
    let model = Arc::new(MultiTurnToolModel {
        next_call: Mutex::new(None),
        outputs: Mutex::new(Vec::new()),
    });
    let bytes = travel_test_component_bytes();
    let session = setup_travel_session(
        "sess-unverified",
        dir.path(),
        journal.clone(),
        model.clone(),
        &bytes,
    );
    session.start().await.unwrap();

    *model.next_call.lock().unwrap() = Some(("c1", json!({ "mode": "step1" })));
    session.submit("s1").await.unwrap();
    // Forward of trap_undo behaves identically to step2 (writes world and commits checkpoint).
    *model.next_call.lock().unwrap() = Some(("c2", json!({ "mode": "trap_undo" })));
    session.submit("s2").await.unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.path().join("note.txt")).unwrap(),
        "world"
    );

    let checkpoints = journal.checkpoints.lock().unwrap().clone();
    let r_init = initial_published_checkpoint(&checkpoints);
    let muts: Vec<AgentMutationRecord> = checkpoints
        .iter()
        .flat_map(|(_, b)| b.iter().cloned())
        .collect();
    let m1 = muts[0].clone();
    let m2_trap = muts[1].clone();

    let h2 = hex_head("h2");
    let h0 = hex_head("h0");
    let out = session
        .recover_with_travel(
            TravelPlan {
                operation_id: "op-trap-undo".into(),
                recover: r_init.clone(),
                direction: MutationDirection::Undo,
                expected_head: h2.clone(),
                target_head: h0.clone(),
                mutations: vec![m1.clone(), m2_trap.clone()],
                crosses_barrier: false,
            },
            None,
        )
        .await
        .unwrap();
    let failure = match out {
        TravelOutcome::FailedUnverified(f) => f,
        other => panic!("expected FailedUnverified, got {other:?}"),
    };
    assert_eq!(failure.expected_head, h2);
    assert_eq!(failure.known_effects.len(), 1);
    assert_eq!(
        std::fs::read_to_string(dir.path().join("note.txt")).unwrap(),
        "dirty"
    );
    assert!(journal.recovered_heads.lock().unwrap().is_empty());

    // An inspection checkpoint can persist execution metadata while the lock is active.
    session.checkpoint().await.unwrap();
    let pending = journal
        .load_mutation_ledger("sess-unverified")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pending.travel_failure.as_ref(), Some(&failure));

    // Subsequent travel is locked out while travel_failure is active.
    let retry_err = session
        .recover_with_travel(
            TravelPlan {
                operation_id: "op-retry".into(),
                recover: r_init,
                direction: MutationDirection::Undo,
                expected_head: h2.clone(),
                target_head: h0,
                mutations: vec![m1, m2_trap],
                crosses_barrier: false,
            },
            None,
        )
        .await
        .unwrap();
    assert!(
        matches!(retry_err, TravelOutcome::RejectedPreEffect { .. }),
        "{retry_err:?}"
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("note.txt")).unwrap(),
        "dirty"
    );

    // Normal conversation turn on successor branch succeeds, copies failure into state barrier,
    // records h2 into ledger.irreversible_barriers, and clears ledger.travel_failure.
    session.submit("continue branch").await.unwrap();
    let ledger_after = journal
        .load_mutation_ledger("sess-unverified")
        .await
        .unwrap()
        .unwrap();
    assert!(ledger_after.travel_failure.is_none());
    assert_eq!(ledger_after.irreversible_barriers, vec![h2]);
    {
        let checkpoints_after = journal.checkpoints.lock().unwrap();
        let last_recover = &checkpoints_after.last().unwrap().0;
        assert_eq!(last_recover.state.travel_failure_barrier(), Some(&failure));
    }
    session.close().await.unwrap();
}

#[tokio::test]
async fn real_coding_wasm_round_trips_write_edit_patch_apply_patch_and_rejections() {
    let wasm_path = std::env::var_os("MICROCRAB_CODING_WASM")
        .expect("set MICROCRAB_CODING_WASM to the current Coding component for mutation travel");
    let bytes = std::fs::read(&wasm_path).expect("read MICROCRAB_CODING_WASM");
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("big.bin"), vec![b'x'; 1_048_577]).unwrap();

    struct CodingScriptedModel {
        step: Mutex<String>,
        phase: AtomicUsize,
        last_tool_outputs: Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl Client for CodingScriptedModel {
        async fn complete(
            &self,
            content: &Content,
            _: &dyn Auditor,
            _: &dyn microcrab_auditor::VariableView,
            _: CancellationToken,
        ) -> Result<Response, microcrab_generate_transport::Error> {
            let mut latest_hash = None;
            let mut recorded_outputs = Vec::new();
            for item in &content.items {
                if let ContentItem::Tool { content, .. } = item {
                    recorded_outputs.push(content.clone());
                    if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(content)
                        && let Some(hash) = parsed.get("file_hash").and_then(|v| v.as_str())
                    {
                        latest_hash = Some(hash.to_owned());
                    }
                }
            }
            *self.last_tool_outputs.lock().unwrap() = recorded_outputs.clone();
            let step = self.step.lock().unwrap().clone();
            let round = self.phase.fetch_add(1, Ordering::SeqCst);
            let tool_calls = match (step.as_str(), round) {
                ("turn_write_empty", 0) => vec![ToolCall {
                    provider_metadata: None,
                    id: "c_w_empty".into(),
                    name: "write".into(),
                    arguments: json!({ "path": "empty.txt", "content": "" }),
                }],
                ("turn_write", 0) => vec![ToolCall {
                    provider_metadata: None,
                    id: "c_w".into(),
                    name: "write".into(),
                    arguments: json!({ "path": "app.txt", "content": "one\ntwo\nthree\n" }),
                }],
                ("turn_edit", 0) => vec![ToolCall {
                    provider_metadata: None,
                    id: "c_r1".into(),
                    name: "read".into(),
                    arguments: json!({ "path": "app.txt" }),
                }],
                ("turn_edit", 1) => vec![ToolCall {
                    provider_metadata: None,
                    id: "c_e".into(),
                    name: "edit".into(),
                    arguments: json!({
                        "path": "app.txt",
                        "expected_hash": latest_hash.clone().unwrap_or_else(|| panic!("missing file_hash in {recorded_outputs:?}")),
                        "old_string": "two",
                        "new_string": "TWO",
                    }),
                }],
                ("turn_patch", 0) => vec![ToolCall {
                    provider_metadata: None,
                    id: "c_r2".into(),
                    name: "read".into(),
                    arguments: json!({ "path": "app.txt" }),
                }],
                ("turn_patch", 1) => vec![ToolCall {
                    provider_metadata: None,
                    id: "c_p".into(),
                    name: "patch".into(),
                    arguments: json!({
                        "path": "app.txt",
                        "expected_hash": latest_hash.clone().unwrap_or_else(|| panic!("missing file_hash in {recorded_outputs:?}")),
                        "replacements": [
                            { "old_string": "one", "new_string": "ONE" },
                            { "old_string": "three", "new_string": "THREE" }
                        ],
                    }),
                }],
                ("turn_apply_patch", 0) => vec![ToolCall {
                    provider_metadata: None,
                    id: "c_r3".into(),
                    name: "read".into(),
                    arguments: json!({ "path": "app.txt" }),
                }],
                ("turn_apply_patch", 1) => vec![ToolCall {
                    provider_metadata: None,
                    id: "c_r4".into(),
                    name: "read".into(),
                    arguments: json!({ "path": "empty.txt" }),
                }],
                ("turn_apply_patch", 2) => {
                    let prev_outputs = self.last_tool_outputs.lock().unwrap().clone();
                    let h_app = serde_json::from_str::<serde_json::Value>(
                        &prev_outputs[prev_outputs.len() - 2],
                    )
                    .unwrap()["file_hash"]
                        .as_str()
                        .unwrap()
                        .to_owned();
                    let h_empty =
                        serde_json::from_str::<serde_json::Value>(prev_outputs.last().unwrap())
                            .unwrap()["file_hash"]
                            .as_str()
                            .unwrap()
                            .to_owned();
                    vec![ToolCall {
                        provider_metadata: None,
                        id: "c_ap".into(),
                        name: "apply_patch".into(),
                        arguments: json!({
                            "patch": "*** Begin Patch\n*** Add File: extra.txt\n+hi\n*** Update File: app.txt\n@@\n-THREE\n+FINAL\n*** Update File: empty.txt\n*** Move to: moved_empty.txt\n*** End Patch",
                            "preconditions": [
                                { "path": "extra.txt", "expected": "missing" },
                                { "path": "app.txt", "expected": h_app },
                                { "path": "empty.txt", "expected": h_empty },
                                { "path": "moved_empty.txt", "expected": "missing" }
                            ]
                        }),
                    }]
                }
                ("turn_big_overwrite", 0) => vec![ToolCall {
                    provider_metadata: None,
                    id: "c_big".into(),
                    name: "write".into(),
                    arguments: json!({ "path": "big.bin", "content": "small" }),
                }],
                _ => vec![],
            };
            Ok(Response {
                provider_metadata: None,
                content: "done".into(),
                tool_calls,
                usage: Usage::default(),
            })
        }
    }

    let local = Arc::new(NativeHost::new(dir.path(), Default::default()).unwrap());
    let host: Arc<dyn Host> = Arc::new(AuthorityHost(local));
    let agent = WasmAgent::load_selected(
        &bytes,
        WasmLimits::default(),
        host.clone(),
        "coding",
        "build",
    )
    .unwrap();
    let model = Arc::new(CodingScriptedModel {
        step: Mutex::new("init".into()),
        phase: AtomicUsize::new(0),
        last_tool_outputs: Mutex::new(Vec::new()),
    });
    let journal = Arc::new(RecordingMutationJournal::new());
    let permission: Arc<dyn SessionPermission> = Arc::new(AllowTools::new([
        "read",
        "write",
        "edit",
        "patch",
        "apply_patch",
    ]));
    let runtime = Runtime::new(
        agent
            .tools()
            .iter()
            .map(|t| ToolRegistration::Wasm(t.clone()))
            .collect(),
        permission.clone(),
    )
    .unwrap()
    .with_agent_binding(agent.lifecycle())
    .unwrap();
    let perms = PermissionConfig {
        overrides: permission.initial_overrides(),
        ..Default::default()
    };
    let session = Session::builder_arc(model.clone(), runtime)
        .session_id("sess-real-coding")
        .journal_arc(journal.clone())
        .host(host)
        .agent(agent.agents()[0].clone())
        .permissions(perms)
        .build()
        .unwrap();
    session.start().await.unwrap();
    session.select_mode("build").await.unwrap();

    for step in [
        "turn_write_empty",
        "turn_write",
        "turn_edit",
        "turn_patch",
        "turn_apply_patch",
    ] {
        *model.step.lock().unwrap() = step.into();
        model.phase.store(0, Ordering::SeqCst);
        session.submit(step).await.unwrap();
    }

    assert!(
        !dir.path().join("empty.txt").exists(),
        "empty.txt still exists! last outputs: {:?}",
        model.last_tool_outputs.lock().unwrap()
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("moved_empty.txt")).unwrap(),
        ""
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("extra.txt")).unwrap(),
        "hi\n"
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("app.txt")).unwrap(),
        "ONE\nTWO\nFINAL\n"
    );

    // Coding-owned >1 MiB overwrite rejection BEFORE registering any intent.
    *model.step.lock().unwrap() = "turn_big_overwrite".into();
    model.phase.store(0, Ordering::SeqCst);
    session.submit("turn_big_overwrite").await.unwrap();
    assert_eq!(
        std::fs::metadata(dir.path().join("big.bin")).unwrap().len(),
        1_048_577
    );
    let checkpoints = journal.checkpoints.lock().unwrap().clone();
    assert!(
        checkpoints.last().unwrap().1.is_empty(),
        "rejected >1 MiB overwrite must produce zero mutation records"
    );

    let r_init = initial_published_checkpoint(&checkpoints);
    let muts: Vec<AgentMutationRecord> = checkpoints
        .iter()
        .flat_map(|(_, b)| b.iter().cloned())
        .collect();
    assert_eq!(
        muts.len(),
        5,
        "expected write_empty, write, edit, patch, apply_patch"
    );
    let r_after_all = checkpoints.last().unwrap().0.clone();

    // External edit pre-effect rejection before any disk write.
    std::fs::write(dir.path().join("app.txt"), "external\n").unwrap();
    let pre_reject = session
        .recover_with_travel(
            TravelPlan {
                operation_id: "coding-pre-reject".into(),
                recover: r_init.clone(),
                direction: MutationDirection::Undo,
                expected_head: hex_head("coding-h5"),
                target_head: hex_head("coding-h0"),
                mutations: muts.clone(),
                crosses_barrier: false,
            },
            None,
        )
        .await
        .unwrap();
    assert!(
        matches!(pre_reject, TravelOutcome::RejectedPreEffect { .. }),
        "{pre_reject:?}"
    );
    std::fs::write(dir.path().join("app.txt"), "ONE\nTWO\nFINAL\n").unwrap();

    // Full multi-turn Undo back to initial empty workspace (except pre-existing big.bin).
    let undo_out = session
        .recover_with_travel(
            TravelPlan {
                operation_id: "coding-undo-all".into(),
                recover: r_init,
                direction: MutationDirection::Undo,
                expected_head: hex_head("coding-h5"),
                target_head: hex_head("coding-h0"),
                mutations: muts.clone(),
                crosses_barrier: false,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(undo_out, TravelOutcome::Committed);
    assert!(
        !dir.path().join("empty.txt").exists(),
        "empty.txt still exists! last outputs: {:?}",
        model.last_tool_outputs.lock().unwrap()
    );
    assert!(!dir.path().join("moved_empty.txt").exists());
    assert!(!dir.path().join("extra.txt").exists());
    assert!(!dir.path().join("app.txt").exists());
    assert_eq!(
        std::fs::metadata(dir.path().join("big.bin")).unwrap().len(),
        1_048_577
    );

    // Full Redo back to final state (including distinct empty moved file).
    let redo_out = session
        .recover_with_travel(
            TravelPlan {
                operation_id: "coding-redo-all".into(),
                recover: r_after_all,
                direction: MutationDirection::Redo,
                expected_head: hex_head("coding-h0"),
                target_head: hex_head("coding-h5"),
                mutations: muts,
                crosses_barrier: false,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(redo_out, TravelOutcome::Committed);
    assert!(
        !dir.path().join("empty.txt").exists(),
        "empty.txt still exists! last outputs: {:?}",
        model.last_tool_outputs.lock().unwrap()
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("moved_empty.txt")).unwrap(),
        ""
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("extra.txt")).unwrap(),
        "hi\n"
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("app.txt")).unwrap(),
        "ONE\nTWO\nFINAL\n"
    );
    session.close().await.unwrap();
}
