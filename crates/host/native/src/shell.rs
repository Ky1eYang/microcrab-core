//! Local Host assembly and file/workspace facade. Process execution has one owner.
//!
//! Shell `cwd` validation enforces a workspace-relative non-symlink directory;
//! OS user/ACL permissions and configured `ResourceLimits` govern execution.

use async_trait::async_trait;
use microcrab_host_api::{Host, HostInfo, OsFamily, ToolError};
use std::path::{Path, PathBuf};
use std::sync::{Arc, atomic::Ordering};
use tokio_util::sync::CancellationToken;

use crate::resource_policy::{ResourceLimits, ResourceMonitor};

#[derive(Clone)]
pub struct NativeHost {
    pub(crate) root: PathBuf,
    pub(crate) interpreter: PathBuf,
    pub(crate) limits: ResourceLimits,
    pub(crate) workspace: Arc<tokio::sync::RwLock<()>>,
    pub(crate) jobs: Arc<crate::jobs::ProcessStore>,
    pub(crate) resource_pool: Arc<crate::process::HostResourcePool>,
    pub(crate) monitor: Arc<ResourceMonitor>,
    pub(crate) file_writes: Arc<
        std::sync::Mutex<
            std::collections::HashMap<PathBuf, std::sync::Weak<tokio::sync::Mutex<()>>>,
        >,
    >,
    process_execution: Arc<std::sync::atomic::AtomicBool>,
    pub(crate) resources: Arc<crate::resources::HandleTable>,
    pub(crate) net: Arc<crate::net::NetStore>,
}

impl NativeHost {
    pub fn new(root: impl AsRef<Path>, limits: ResourceLimits) -> Result<Self, ToolError> {
        Self::assemble(root, limits, true)
    }

    /// Assemble a file-only backend without requiring an installed interpreter.
    /// Process execution remains disabled across every clone.
    pub fn new_filesystem(
        root: impl AsRef<Path>,
        limits: ResourceLimits,
    ) -> Result<Self, ToolError> {
        Self::assemble(root, limits, false)
    }

    fn assemble(
        root: impl AsRef<Path>,
        limits: ResourceLimits,
        processes: bool,
    ) -> Result<Self, ToolError> {
        if let Err(reason) = limits.validate() {
            return Err(ToolError::invalid_request(reason));
        }
        let root = std::fs::canonicalize(root)?;
        if !root.is_dir() {
            return Err(ToolError::invalid_request("host root must be a directory"));
        }
        let monitor = Arc::new(ResourceMonitor::default());
        let resource_pool = Arc::new(crate::process::HostResourcePool::new(
            limits.clone(),
            Arc::clone(&monitor),
        ));
        Ok(Self {
            root,
            interpreter: if processes {
                interpreter()?
            } else {
                PathBuf::new()
            },
            workspace: Arc::new(tokio::sync::RwLock::new(())),
            jobs: Arc::new(crate::jobs::ProcessStore::default()),
            resource_pool,
            monitor,
            file_writes: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            process_execution: Arc::new(std::sync::atomic::AtomicBool::new(processes)),
            resources: Arc::new(crate::resources::HandleTable::default()),
            net: Arc::new(crate::net::NetStore::default()),
            limits,
        })
    }

    pub fn limits(&self) -> &ResourceLimits {
        &self.limits
    }

    /// Configure host-level `(host/IP, port)` network authorization policy.
    pub fn set_net_policy(
        &self,
        policy: microcrab_host_api::NetPolicy,
    ) -> Result<(), ToolError> {
        self.net.set_policy(policy).map_err(ToolError::Host)
    }

    /// One-way startup policy, shared by clones; not a sandbox and not a means
    /// to terminate processes admitted before this policy was configured.
    pub fn disable_process_execution(&self) {
        self.process_execution.store(false, Ordering::SeqCst);
    }

    pub(crate) fn require_process_execution(
        &self,
        capability: &'static str,
    ) -> Result<(), ToolError> {
        if self.process_execution.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(ToolError::unsupported(capability))
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn markdown_reference(
        self: &Arc<Self>,
        kind: impl Into<String>,
        paths: Vec<PathBuf>,
    ) -> Result<microcrab_host_api::DynReference, microcrab_host_api::ReferenceError> {
        let host: Arc<dyn Host> = self.clone();
        microcrab_host_api::DynReference::new(
            microcrab_host_api::HostMarkdownReference::from_host(kind, host, paths),
        )
    }

    pub fn skills_reference(
        self: &Arc<Self>,
        kind: impl Into<String>,
        roots: Vec<PathBuf>,
    ) -> Result<microcrab_host_api::DynReference, microcrab_host_api::ReferenceError> {
        let host: Arc<dyn Host> = self.clone();
        microcrab_host_api::DynReference::new(
            microcrab_host_api::HostSkillsReference::from_host(kind, host, roots),
        )
    }

    async fn state_glob_read<T: Send + 'static>(
        &self,
        ctx: &microcrab_host_api::OpContext,
        work: impl FnOnce(&Path, &CancellationToken) -> Result<T, ToolError> + Send + 'static,
    ) -> Result<T, ToolError> {
        let token = ctx.cancel.child_token();
        let _cancel_on_drop = token.clone().drop_guard();
        ctx.run(async {
            let guard = self.workspace.clone().read_owned().await;
            let root = self.root.clone();
            let result = tokio::task::spawn_blocking(move || {
                let _guard = guard;
                work(&root, &token)
            })
            .await
            .map_err(|error| {
                ToolError::Worker(
                    microcrab_host_api::ErrorReason::from(error.to_string())
                        .with_public_reason("Host file worker failed"),
                )
            })
            .and_then(std::convert::identity);
            Ok(result)
        })
        .await?
    }
}

#[async_trait]
impl Host for NativeHost {
    fn file_version_authority(&self) -> Option<String> {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            let root = self.root.to_str()?;
            let machine = std::fs::read_to_string("/etc/machine-id").ok()?;
            let machine = machine.trim();
            if machine.len() != 32 || !machine.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            let metadata = self.root.metadata().ok()?;
            use sha2::{Digest, Sha256};
            let facts = format!(
                "microcrab.local-file-authority.v2\0{machine}:{}:{}:{root}",
                metadata.dev(),
                metadata.ino()
            );
            Some(format!(
                "local-linux:{:x}",
                Sha256::digest(facts.as_bytes())
            ))
        }
        #[cfg(not(target_os = "linux"))]
        None
    }

    fn tool_capabilities(&self) -> Vec<String> {
        [
            "read",
            "write",
            "file_mutation",
            "glob",
            "grep",
            "read_file",
            "cache_point",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    }

    async fn normalize_resource(
        &self,
        path: PathBuf,
        cancellation: CancellationToken,
    ) -> Result<String, ToolError> {
        let root = self.root.clone();
        let token = cancellation.child_token();
        let _cancel_on_drop = token.clone().drop_guard();
        tokio::task::spawn_blocking(move || {
            crate::paths::cancelled(&token)?;
            let path = crate::paths::admit(&root, &path)?;
            let resource = crate::paths::returned_text(&root, &path)?;
            let resource = if resource.is_empty() {
                ".".into()
            } else {
                resource
            };
            #[cfg(windows)]
            let resource = resource.to_lowercase();
            crate::paths::cancelled(&token)?;
            Ok(resource)
        })
        .await
        .map_err(|error| {
            ToolError::Worker(
                microcrab_host_api::ErrorReason::from(error.to_string())
                    .with_public_reason("Host file worker failed"),
            )
        })?
    }

    async fn read_text(
        &self,
        request: microcrab_host_api::ReadRequest,
        cancellation: CancellationToken,
    ) -> Result<microcrab_host_api::ReadOutput, ToolError> {
        let token = cancellation.child_token();
        let _cancel_on_drop = token.clone().drop_guard();
        let guard = tokio::select! {
            biased;
            _ = token.cancelled() => return Err(ToolError::Cancelled),
            guard = self.workspace.clone().read_owned() => guard,
        };
        let root = self.root.clone();
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            crate::text::read_text(&root, request, &token)
        })
        .await
        .map_err(|error| {
            ToolError::Worker(
                microcrab_host_api::ErrorReason::from(error.to_string())
                    .with_public_reason("Host file worker failed"),
            )
        })?
    }

    async fn write(
        &self,
        request: microcrab_host_api::WriteRequest,
        cancellation: CancellationToken,
    ) -> Result<microcrab_host_api::WriteOutput, ToolError> {
        let token = cancellation.child_token();
        let _cancel_on_drop = token.clone().drop_guard();
        crate::paths::cancelled(&token)?;
        let path = crate::paths::admit(&self.root, Path::new(&request.path))?;
        #[cfg(windows)]
        let path = PathBuf::from(path.to_string_lossy().to_lowercase());
        let lock = {
            let mut writes = self
                .file_writes
                .lock()
                .map_err(|_| ToolError::worker("file admission lock poisoned"))?;
            writes.retain(|_, weak| weak.strong_count() != 0);
            if let Some(lock) = writes.get(&path).and_then(std::sync::Weak::upgrade) {
                lock
            } else {
                let lock = Arc::new(tokio::sync::Mutex::new(()));
                writes.insert(path, Arc::downgrade(&lock));
                lock
            }
        };
        let admission = async {
            let workspace = self.workspace.clone().read_owned().await;
            let path = lock.lock_owned().await;
            (workspace, path)
        };
        let (workspace, path) = tokio::select! {
            biased;
            _ = token.cancelled() => return Err(ToolError::Cancelled),
            guards = admission => guards,
        };
        let root = self.root.clone();
        tokio::task::spawn_blocking(move || {
            let (_workspace, _path) = (workspace, path);
            crate::text::write(&root, request, &token)
        })
        .await
        .map_err(|error| {
            ToolError::Worker(
                microcrab_host_api::ErrorReason::from(error.to_string())
                    .with_public_reason("Host file worker failed"),
            )
        })?
    }

    async fn preflight_mutations(
        &self,
        mutations: Vec<microcrab_host_api::FileMutation>,
        cancellation: CancellationToken,
    ) -> Result<Vec<microcrab_host_api::FileMutation>, ToolError> {
        Ok(self.file_mutations(mutations, false, cancellation).await?.0)
    }

    async fn mutate(
        &self,
        mutation: microcrab_host_api::FileMutation,
        cancellation: CancellationToken,
    ) -> Result<microcrab_host_api::MutationOutput, ToolError> {
        let (_, mut outputs) = self
            .file_mutations(vec![mutation], true, cancellation)
            .await?;
        // file_mutations commits exactly one operation when commit_one is true.
        Ok(outputs.remove(0))
    }

    async fn glob(
        &self,
        request: microcrab_host_api::GlobRequest,
        cancellation: CancellationToken,
    ) -> Result<microcrab_host_api::GlobOutput, ToolError> {
        let token = cancellation.child_token();
        let _cancel_on_drop = token.clone().drop_guard();
        let guard = tokio::select! {
            biased;
            _ = token.cancelled() => return Err(ToolError::Cancelled),
            guard = self.workspace.clone().read_owned() => guard,
        };
        let root = self.root.clone();
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            crate::search::glob_files(&root, request, &token)
        })
        .await
        .map_err(|error| {
            ToolError::Worker(
                microcrab_host_api::ErrorReason::from(error.to_string())
                    .with_public_reason("Host file worker failed"),
            )
        })?
    }

    async fn glob_ignore_snapshot(
        &self,
        ctx: &microcrab_host_api::OpContext,
    ) -> Result<microcrab_host_api::GlobIgnoreSnapshot, ToolError> {
        self.state_glob_read(ctx, crate::search::glob_ignore_snapshot)
            .await
    }

    async fn glob_with_ignore_rules(
        &self,
        ctx: &microcrab_host_api::OpContext,
        request: microcrab_host_api::GlobRequest,
        rules: Vec<microcrab_host_api::GlobIgnoreRuleFile>,
    ) -> Result<microcrab_host_api::GlobOutput, ToolError> {
        self.state_glob_read(ctx, move |root, token| {
            crate::search::glob_with_ignore_rules(root, request, rules, token)
        })
        .await
    }

    async fn glob_ignored_paths(
        &self,
        ctx: &microcrab_host_api::OpContext,
    ) -> Result<Vec<String>, ToolError> {
        self.state_glob_read(ctx, crate::search::glob_ignored_paths)
            .await
    }

    async fn glob_with_ignored_paths(
        &self,
        ctx: &microcrab_host_api::OpContext,
        request: microcrab_host_api::GlobRequest,
        paths: Vec<String>,
    ) -> Result<microcrab_host_api::ResolvedGlobOutput, ToolError> {
        self.state_glob_read(ctx, move |root, token| {
            crate::search::glob_with_ignored_paths(root, request, paths, token)
        })
        .await
    }

    async fn grep(
        &self,
        request: microcrab_host_api::GrepRequest,
        cancellation: CancellationToken,
    ) -> Result<microcrab_host_api::GrepOutput, ToolError> {
        let token = cancellation.child_token();
        let _cancel_on_drop = token.clone().drop_guard();
        let guard = tokio::select! {
            biased;
            _ = token.cancelled() => return Err(ToolError::Cancelled),
            guard = self.workspace.clone().read_owned() => guard,
        };
        let root = self.root.clone();
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            crate::search::grep_files(&root, request, &token)
        })
        .await
        .map_err(|error| {
            ToolError::Worker(
                microcrab_host_api::ErrorReason::from(error.to_string())
                    .with_public_reason("Host file worker failed"),
            )
        })?
    }

    fn info(&self) -> Result<HostInfo, ToolError> {
        let os_family = if cfg!(windows) {
            OsFamily::Windows
        } else if cfg!(unix) {
            OsFamily::Unix
        } else {
            OsFamily::Other
        };
        let (path_separator, newline) = match os_family {
            OsFamily::Windows => ("\\", "\r\n"),
            OsFamily::Unix => ("/", "\n"),
            OsFamily::Other => {
                return Err(ToolError::invalid_request(
                    "cannot determine Host path separator and newline for this OS family",
                ));
            }
        };
        Ok(HostInfo {
            os_family,
            os: std::env::consts::OS.into(),
            arch: std::env::consts::ARCH.into(),
            shell: self.interpreter.to_string_lossy().into_owned(),
            path_separator: path_separator.into(),
            newline: newline.into(),
            // The linker overlays only execution imports actually linked to the guest.
            capabilities: Vec::new(),
            resources: None,
            virtual_shell: None,
            description: Some(crate::paths::DESCRIPTION.into()),
        })
    }

    async fn cache_point(
        &self,
        request: microcrab_host_api::CachePointRequest,
        cancellation: CancellationToken,
    ) -> Result<microcrab_host_api::FileCachePoint, ToolError> {
        let token = cancellation.child_token();
        let _cancel_on_drop = token.clone().drop_guard();
        let guard = tokio::select! {
            biased;
            _ = token.cancelled() => return Err(ToolError::Cancelled),
            guard = self.workspace.clone().read_owned() => guard,
        };
        let root = self.root.clone();
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            crate::cache::capture(&root, request, &token)
        })
        .await
        .map_err(|error| {
            ToolError::Worker(
                microcrab_host_api::ErrorReason::from(error.to_string())
                    .with_public_reason("Host file worker failed"),
            )
        })?
    }

    fn supports_private_file_read(&self) -> bool {
        true
    }

    async fn read_private_file(
        &self,
        path: PathBuf,
        buffer: microcrab_host_api::PrivateFileBuffer,
        context: &microcrab_host_api::OpContext,
    ) -> Result<microcrab_host_api::PrivateFileBuffer, ToolError> {
        self.read_private_file_owned(path, buffer, context).await
    }

    async fn read_file(
        &self,
        path: PathBuf,
        max_bytes: usize,
        cancellation: CancellationToken,
    ) -> Result<Vec<u8>, ToolError> {
        let token = cancellation.child_token();
        let _cancel_on_drop = token.clone().drop_guard();
        let workspace = tokio::select! {
            biased;
            _ = token.cancelled() => return Err(ToolError::Cancelled),
            guard = self.workspace.clone().read_owned() => guard,
        };
        let root = self.root.clone();
        tokio::task::spawn_blocking(move || {
            let _workspace = workspace;
            crate::file::read(&root, path, max_bytes, &token)
        })
        .await
        .map_err(|error| {
            ToolError::Worker(
                microcrab_host_api::ErrorReason::from(error.to_string())
                    .with_public_reason("Host file worker failed"),
            )
        })?
    }
}

/// Freeze an absolute interpreter at construction. In particular, Windows must
/// never search an untrusted invocation cwd for a shadow pwsh.exe.
fn interpreter() -> Result<PathBuf, ToolError> {
    #[cfg(windows)]
    {
        if let Some(path) = std::env::var_os("PATH") {
            for directory in std::env::split_paths(&path).filter(|path| path.is_absolute()) {
                let candidate = directory.join("pwsh.exe");
                match std::fs::canonicalize(candidate) {
                    Ok(path) if path.is_file() => return Ok(path),
                    Ok(_) => continue,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(error.into()),
                }
            }
        }
        Err(ToolError::invalid_request(
            "pwsh.exe must be installed in an absolute PATH directory",
        ))
    }
    #[cfg(unix)]
    {
        if let Some(path) = std::env::var_os("PATH") {
            for directory in std::env::split_paths(&path).filter(|path| path.is_absolute()) {
                let candidate = directory.join("bash");
                match std::fs::canonicalize(candidate) {
                    Ok(path) if path.is_file() => return Ok(path),
                    Ok(_) => continue,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(error.into()),
                }
            }
        }
        Err(ToolError::invalid_request(
            "bash must be installed in an absolute PATH directory",
        ))
    }
}

/// PowerShell and inherited native console programs must agree with the UTF-8
/// capture decoder. Keep the caller script verbatim after the encoding preamble.
#[cfg(windows)]
pub(crate) fn utf8_script(script: &str) -> String {
    format!(
        "[Console]::InputEncoding = [System.Text.UTF8Encoding]::new($false); [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); $OutputEncoding = [Console]::OutputEncoding;\n{script}"
    )
}
