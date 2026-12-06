//! Bounded ordinary-file primitives. Each blocking worker retains admission and
//! private-path policy until I/O settles, even after its caller is dropped.
//! Write operations take the workspace write lock to coordinate with tool CAS writes
//! and recovery; open handles enforce owner principal and cancellation bounds.
use crate::{LocalHost, resources::FileAccess};
use async_trait::async_trait;
use bytes::Bytes;
use microcrab_host_api::{
    BoxStream, FsApi, ToolError,
    filesystem::{DirEntry, FileHandle, FileKind, FileMeta, ListBatchEntry, ListOptions, OpenOptions},
    types::{ErrorCategory, HostError, OpContext, Result},
};
use std::{
    collections::VecDeque,
    fs,
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

const CHUNK_BYTES: usize = 1024 * 1024;
const DEFAULT_STREAM_BATCH_SIZE: usize = 128;

fn failure(message: &'static str) -> HostError {
    HostError::known(ErrorCategory::Io, message)
}
fn tool_error(error: ToolError) -> HostError {
    error.into_host_error()
}
fn admitted(host: &LocalHost, path: &Path) -> Result<PathBuf> {
    crate::paths::admit(&host.root, path).map_err(tool_error)
}
fn metadata(path: &Path) -> Result<FileMeta> {
    let metadata = fs::symlink_metadata(path)?;
    let kind = if metadata.is_dir() {
        FileKind::Directory
    } else if metadata.is_file() {
        // Reuse the ordinary-file/hard-link checks, including Win32 handle checks.
        crate::workspace::open_regular(path).map_err(tool_error)?;
        FileKind::File
    } else {
        return Err(HostError::unsupported_known("filesystem.special-file"));
    };
    Ok(FileMeta {
        kind,
        size: metadata.len(),
        modified: metadata.modified().ok(),
    })
}

fn verify_admitted_parent_dir(host: &LocalHost, target: &Path) -> Result<PathBuf> {
    let parent = target
        .parent()
        .ok_or_else(|| HostError::known(ErrorCategory::Permission, "target has no parent"))?;
    let admitted_parent = admitted(host, parent)?;
    let meta = fs::symlink_metadata(&admitted_parent)?;
    if crate::paths::reparse(&meta) || !meta.is_dir() {
        return Err(HostError::known(
            ErrorCategory::Permission,
            "target parent is not an ordinary directory",
        ));
    }
    Ok(admitted_parent)
}

fn effective_max_depth(options: ListOptions) -> usize {
    if !options.recursive {
        return usize::from(options.depth != Some(0));
    }
    options.depth.map_or(usize::MAX, |d| d as usize)
}

fn classify_dir_entry(
    entry: fs::DirEntry,
    include_hidden: bool,
) -> Result<Option<(PathBuf, String, FileKind)>> {
    let path = entry.path();
    let raw_name = entry
        .file_name()
        .into_string()
        .map_err(|_| failure("directory names must be Unicode"))?;
    if !microcrab_host_api::is_portable_file_name(&raw_name) {
        return Err(ToolError::invalid_request("unsupported file path").into_host_error());
    }
    if !include_hidden && raw_name.starts_with('.') {
        return Ok(None);
    }
    let info = fs::symlink_metadata(&path)?;
    let kind = if crate::paths::reparse(&info) {
        if crate::paths::link_node(&path, &info).map_err(tool_error)? {
            FileKind::Symlink
        } else {
            return Ok(None);
        }
    } else if info.is_dir() {
        FileKind::Directory
    } else if info.is_file() {
        FileKind::File
    } else {
        return Ok(None);
    };
    Ok(Some((path, raw_name, kind)))
}

fn list_recursive(
    _host: &LocalHost,
    ctx: &OpContext,
    base: &Path,
    options: ListOptions,
) -> Result<Vec<DirEntry>> {
    let max_depth = effective_max_depth(options);
    if max_depth == 0 {
        return Ok(Vec::new());
    }
    let base_info = fs::symlink_metadata(base)?;
    if crate::paths::reparse(&base_info) || !base_info.is_dir() {
        return Err(HostError::known(
            ErrorCategory::Permission,
            "list target is not an ordinary directory",
        ));
    }
    let mut output = Vec::new();
    let mut queue: VecDeque<(PathBuf, String, usize)> =
        VecDeque::from([(base.to_path_buf(), String::new(), 0)]);
    while let Some((dir, prefix, depth)) = queue.pop_front() {
        ctx.check()?;
        for entry in fs::read_dir(&dir)? {
            ctx.check()?;
            let Some((path, raw_name, kind)) =
                classify_dir_entry(entry?, options.include_hidden)?
            else {
                continue;
            };
            let rel_name = if prefix.is_empty() {
                raw_name
            } else {
                format!("{prefix}/{raw_name}")
            };
            if kind == FileKind::Directory && depth + 1 < max_depth {
                queue.push_back((path, rel_name.clone(), depth + 1));
            }
            output.push(DirEntry {
                name: rel_name,
                kind,
            });
        }
    }
    output.sort_by(|left, right| left.name.cmp(&right.name));
    ctx.check()?;
    Ok(output)
}

fn validate_remove_tree(
    host: &LocalHost,
    ctx: &OpContext,
    dir: &Path,
    dirs: &mut Vec<PathBuf>,
    files: &mut Vec<PathBuf>,
) -> Result<()> {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        ctx.check()?;
        let info = fs::symlink_metadata(&current)?;
        if crate::paths::reparse(&info) || !info.is_dir() {
            return Err(HostError::known(
                ErrorCategory::Permission,
                "cannot remove directory containing symlink or special file",
            ));
        }
        admitted(host, &current)?;
        dirs.push(current.clone());
        for entry in fs::read_dir(&current)? {
            ctx.check()?;
            let entry = entry?;
            let path = entry.path();
            admitted(host, &path)?;
            let child_info = fs::symlink_metadata(&path)?;
            if crate::paths::reparse(&child_info) {
                return Err(HostError::known(
                    ErrorCategory::Permission,
                    "cannot remove directory containing symlink or reparse point",
                ));
            }
            if child_info.is_dir() {
                stack.push(path);
            } else if child_info.is_file() {
                crate::workspace::open_regular(&path).map_err(tool_error)?;
                files.push(path);
            } else {
                return Err(HostError::unsupported_known("filesystem.special-file"));
            }
        }
    }
    Ok(())
}

impl LocalHost {
    pub(crate) async fn read_private_file_owned(
        &self,
        path: PathBuf,
        mut buffer: microcrab_host_api::PrivateFileBuffer,
        ctx: &OpContext,
    ) -> std::result::Result<microcrab_host_api::PrivateFileBuffer, ToolError> {
        self.filesystem_work(ctx, false, move |host, ctx| {
            if buffer.max_bytes() == 0 {
                return Err(ToolError::FileLimit.into_host_error());
            }
            let path = crate::paths::admit(&host.root, &path).map_err(tool_error)?;
            let mut file = crate::workspace::open_regular(&path).map_err(tool_error)?;
            let initial_length = file.metadata()?.len();
            let length = usize::try_from(initial_length)
                .map_err(|_| ToolError::FileLimit.into_host_error())?;
            let data = buffer.allocate(length).map_err(tool_error)?;
            // Read directly into the one precharged exact-size allocation. If the
            // length changes, reject instead of delivering a prefix or reallocating.
            for chunk in data.chunks_mut(8192) {
                ctx.check()?;
                file.read_exact(chunk)?;
            }
            if file.metadata()?.len() != initial_length {
                return Err(ToolError::FileConflict.into_host_error());
            }
            ctx.check()?;
            Ok(buffer)
        })
        .await
        .map_err(ToolError::Host)
    }

    async fn filesystem_work<T: Send + 'static>(
        &self,
        ctx: &OpContext,
        exclusive: bool,
        work: impl FnOnce(&LocalHost, &OpContext) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        ctx.check()?;
        let mut scoped = ctx.clone();
        scoped.cancel = ctx.cancel.child_token();
        let cancel_on_drop = scoped.cancel.clone().drop_guard();
        let (shared, write) = scoped
            .run(async {
                let (shared, write) = if exclusive {
                    (None, Some(self.workspace.clone().write_owned().await))
                } else {
                    (Some(self.workspace.clone().read_owned().await), None)
                };
                Ok((shared, write))
            })
            .await?;
        let host = self.clone();
        let result = tokio::task::spawn_blocking(move || {
            let (_shared, _write) = (shared, write);
            scoped.check()?;
            work(&host, &scoped)
        })
        .await
        .map_err(|error| {
            HostError::new(
                ErrorCategory::Io,
                format!("filesystem worker failed: {error}"),
            )
            .with_public_reason("filesystem worker failed")
        })?;
        // Successful opens retain their context until explicit close, owner
        // cancellation/deadline, or the last Host clone is dropped.
        if result.is_ok() {
            cancel_on_drop.disarm();
        }
        result
    }
}

#[async_trait]
impl FsApi for LocalHost {
    fn supports_file_read(&self) -> bool {
        true
    }

    async fn read_file_into(
        &self,
        ctx: &OpContext,
        path: &Path,
        output: &mut (dyn tokio::io::AsyncWrite + Unpin + Send),
    ) -> Result<()> {
        use tokio::io::AsyncWriteExt;

        let scoped = OpContext {
            cancel: ctx.cancel.child_token(),
            ..ctx.clone()
        };
        let _cancel_on_drop = scoped.cancel.clone().drop_guard();
        let workspace = scoped
            .run(async { Ok(self.workspace.clone().read_owned().await) })
            .await?;
        let host = self.clone();
        let path = path.to_path_buf();
        let worker_ctx = scoped.clone();
        let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
        let worker = tokio::task::spawn_blocking(move || -> Result<()> {
            let _workspace = workspace;
            worker_ctx.check()?;
            let path = admitted(&host, &path)?;
            let mut file = crate::workspace::open_regular(&path).map_err(tool_error)?;
            let mut buffer = [0; 8192];
            loop {
                worker_ctx.check()?;
                let count = match file.read(&mut buffer) {
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    result => result?,
                };
                if count == 0 {
                    return worker_ctx.check();
                }
                if sender.blocking_send(Bytes::copy_from_slice(&buffer[..count])).is_err() {
                    return worker_ctx.check();
                }
            }
        });

        let delivery = scoped
            .run(async {
                while let Some(chunk) = receiver.recv().await {
                    output.write_all(&chunk).await?;
                }
                Ok(())
            })
            .await;
        if delivery.is_err() {
            scoped.cancel.cancel();
        }
        // Dropping the receiver unblocks a producer waiting for sink capacity.
        drop(receiver);
        let retired = worker.await.map_err(|error| {
            HostError::new(ErrorCategory::Io, format!("filesystem worker failed: {error}"))
                .with_public_reason("filesystem worker failed")
        });
        delivery?;
        retired??;
        ctx.check()
    }

    async fn stat(&self, ctx: &OpContext, path: &Path) -> Result<FileMeta> {
        let path = path.to_path_buf();
        self.filesystem_work(ctx, false, move |host, ctx| {
            let path = admitted(host, &path)?;
            let output = metadata(&path)?;
            ctx.check()?;
            Ok(output)
        })
        .await
    }

    async fn list(
        &self,
        ctx: &OpContext,
        path: &Path,
        options: ListOptions,
    ) -> Result<Vec<DirEntry>> {
        ctx.check()?;
        let path = path.to_path_buf();
        self.filesystem_work(ctx, false, move |host, ctx| {
            let path = admitted(host, &path)?;
            if options.recursive {
                return list_recursive(host, ctx, &path, options);
            }
            if options.depth == Some(0) {
                return Ok(Vec::new());
            }
            let mut output = Vec::new();
            for entry in fs::read_dir(path)? {
                ctx.check()?;
                let Some((_path, name, kind)) =
                    classify_dir_entry(entry?, options.include_hidden)?
                else {
                    continue;
                };
                output.push(DirEntry { name, kind });
            }
            output.sort_by(|left, right| left.name.cmp(&right.name));
            ctx.check()?;
            Ok(output)
        })
        .await
    }

    async fn list_stream(
        &self,
        ctx: &OpContext,
        paths: Vec<PathBuf>,
        options: ListOptions,
        batch_size: usize,
    ) -> Result<BoxStream<Vec<ListBatchEntry>>> {
        ctx.check()?;
        let batch_size = if batch_size == 0 {
            DEFAULT_STREAM_BATCH_SIZE
        } else {
            batch_size.clamp(1, 512)
        };
        let mut scoped = ctx.clone();
        scoped.cancel = ctx.cancel.child_token();
        let shared = scoped
            .run(async { Ok(self.workspace.clone().read_owned().await) })
            .await?;

        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let host = self.clone();
        let worker_ctx = scoped.clone();
        let worker = tokio::task::spawn_blocking(move || -> Result<()> {
            let _shared = shared;
            let send_batch = |batch| {
                tokio::runtime::Handle::current()
                    .block_on(worker_ctx.run(async { Ok(tx.send(batch).await.is_ok()) }))
            };
            worker_ctx.check()?;
            let max_depth = effective_max_depth(options);
            if max_depth == 0 || paths.is_empty() {
                return Ok(());
            }
            let mut queue: VecDeque<(u32, PathBuf, String, usize)> = VecDeque::new();
            for (idx, req_path) in paths.iter().enumerate() {
                worker_ctx.check()?;
                let root_index =
                    u32::try_from(idx).map_err(|_| failure("too many list_stream roots"))?;
                let root = admitted(&host, req_path)?;
                let info = fs::symlink_metadata(&root)?;
                if crate::paths::reparse(&info) || !info.is_dir() {
                    return Err(HostError::known(
                        ErrorCategory::Permission,
                        "list target is not an ordinary directory",
                    ));
                }
                queue.push_back((root_index, root, String::new(), 0));
            }
            let mut batch = Vec::with_capacity(batch_size);
            while let Some((root_index, dir, prefix, depth)) = queue.pop_front() {
                worker_ctx.check()?;
                for entry in fs::read_dir(&dir)? {
                    worker_ctx.check()?;
                    let Some((path, raw_name, kind)) =
                        classify_dir_entry(entry?, options.include_hidden)?
                    else {
                        continue;
                    };
                    let rel_name = if prefix.is_empty() {
                        raw_name
                    } else {
                        format!("{prefix}/{raw_name}")
                    };
                    if kind == FileKind::Directory && depth + 1 < max_depth {
                        queue.push_back((root_index, path, rel_name.clone(), depth + 1));
                    }
                    batch.push(ListBatchEntry {
                        root_index,
                        name: rel_name,
                        kind,
                    });
                    if batch.len() >= batch_size {
                        let send = std::mem::replace(&mut batch, Vec::with_capacity(batch_size));
                        if !send_batch(send)? {
                            return Ok(());
                        }
                    }
                }
            }
            if !batch.is_empty() {
                send_batch(batch)?;
            }
            Ok(())
        });

        let state = Some((rx, scoped.cancel.drop_guard(), worker));
        Ok(Box::pin(microcrab_host_api::stream::unfold(
            state,
            |state| async move {
                let (mut rx, guard, worker) = state?;
                if let Some(batch) = rx.recv().await {
                    return Some((Ok(batch), Some((rx, guard, worker))));
                }
                let result = worker.await.map_err(|error| {
                    HostError::new(
                        ErrorCategory::Io,
                        format!("filesystem worker failed: {error}"),
                    )
                    .with_public_reason("filesystem worker failed")
                });
                result
                    .and_then(|outcome| outcome)
                    .err()
                    .map(|error| (Err(error), None))
            },
        )))
    }

    async fn open(&self, ctx: &OpContext, path: &Path, options: OpenOptions) -> Result<FileHandle> {
        ctx.check()?;
        let path = path.to_path_buf();
        let exclusive = options.write;
        self.filesystem_work(ctx, exclusive, move |host, ctx| {
            let path = admitted(host, &path)?;
            if options.write {
                if path == host.root {
                    return Err(HostError::known(
                        ErrorCategory::Permission,
                        "cannot open workspace root for writing",
                    ));
                }
                verify_admitted_parent_dir(host, &path)?;
            }
            let file =
                crate::workspace::open_regular_with_options(&path, options).map_err(tool_error)?;
            host.resources.insert_file_with_access(
                file,
                path,
                ctx.clone(),
                FileAccess {
                    readable: options.read,
                    writable: options.write,
                    append: options.append,
                    temp_cleanup_path: None,
                },
            )
        })
        .await
    }

    async fn read(
        &self,
        ctx: &OpContext,
        handle: FileHandle,
        offset: u64,
        len: usize,
    ) -> Result<Bytes> {
        ctx.check()?;
        if len > CHUNK_BYTES {
            return Err(failure("file read chunk exceeds single-batch limit"));
        }
        self.filesystem_work(ctx, false, move |host, ctx| {
            let entry = host.resources.file(ctx, handle)?;
            let mut resource = entry
                .lock()
                .map_err(|_| failure("file resource lock poisoned"))?;
            if !resource.readable {
                return Err(HostError::known(
                    ErrorCategory::Permission,
                    "file handle was not opened for reading",
                ));
            }
            admitted(host, &resource.path)?;
            let owner = resource.owner.clone();
            owner.check()?;
            let file = resource
                .file
                .as_mut()
                .ok_or_else(|| HostError::known(ErrorCategory::NotFound, "closed file handle"))?;
            file.seek(SeekFrom::Start(offset))?;
            let mut output = vec![0u8; len];
            let mut used = 0;
            while used < len {
                ctx.check()?;
                owner.check()?;
                let end = (used + 8192).min(len);
                let count = file.read(&mut output[used..end])?;
                if count == 0 {
                    break;
                }
                used += count;
            }
            ctx.check()?;
            owner.check()?;
            output.truncate(used);
            Ok(Bytes::from(output))
        })
        .await
    }

    async fn write(
        &self,
        ctx: &OpContext,
        handle: FileHandle,
        offset: u64,
        data: Bytes,
    ) -> Result<usize> {
        ctx.check()?;
        if data.len() > CHUNK_BYTES {
            return Err(failure("file write chunk exceeds single-batch limit"));
        }
        self.filesystem_work(ctx, true, move |host, ctx| {
            let entry = host.resources.file(ctx, handle)?;
            let mut resource = entry
                .lock()
                .map_err(|_| failure("file resource lock poisoned"))?;
            if !resource.writable {
                return Err(HostError::known(
                    ErrorCategory::Permission,
                    "file handle was not opened for writing",
                ));
            }
            admitted(host, &resource.path)?;
            let owner = resource.owner.clone();
            owner.check()?;
            let append = resource.append;
            let file = resource
                .file
                .as_mut()
                .ok_or_else(|| HostError::known(ErrorCategory::NotFound, "closed file handle"))?;
            if !append {
                file.seek(SeekFrom::Start(offset))?;
            }
            let mut written = 0usize;
            for chunk in data.chunks(8192) {
                ctx.check()?;
                owner.check()?;
                file.write_all(chunk)?;
                written += chunk.len();
            }
            ctx.check()?;
            owner.check()?;
            Ok(written)
        })
        .await
    }

    async fn fsync(&self, ctx: &OpContext, handle: FileHandle) -> Result<()> {
        ctx.check()?;
        self.filesystem_work(ctx, false, move |host, ctx| {
            let entry = host.resources.file(ctx, handle)?;
            let mut resource = entry
                .lock()
                .map_err(|_| failure("file resource lock poisoned"))?;
            admitted(host, &resource.path)?;
            let owner = resource.owner.clone();
            owner.check()?;
            let file = resource
                .file
                .as_mut()
                .ok_or_else(|| HostError::known(ErrorCategory::NotFound, "closed file handle"))?;
            file.sync_all()?;
            ctx.check()?;
            owner.check()?;
            Ok(())
        })
        .await
    }

    async fn mkdir(&self, ctx: &OpContext, path: &Path, recursive: bool) -> Result<()> {
        ctx.check()?;
        let path = path.to_path_buf();
        self.filesystem_work(ctx, true, move |host, ctx| {
            let target = admitted(host, &path)?;
            if target == host.root {
                return if recursive {
                    Ok(())
                } else {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        "workspace root already exists",
                    )
                    .into())
                };
            }
            if !recursive {
                verify_admitted_parent_dir(host, &target)?;
                if fs::symlink_metadata(&target).is_ok() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        "directory already exists",
                    )
                    .into());
                }
                fs::create_dir(&target)?;
                return Ok(());
            }
            let mut missing_dirs = Vec::new();
            let mut cursor = target.as_path();
            loop {
                ctx.check()?;
                match fs::symlink_metadata(cursor) {
                    Ok(meta) => {
                        if crate::paths::reparse(&meta) || !meta.is_dir() {
                            return Err(HostError::known(
                                ErrorCategory::Conflict,
                                "existing ancestor is not an ordinary directory",
                            ));
                        }
                        admitted(host, cursor)?;
                        break;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        missing_dirs.push(cursor.to_path_buf());
                        cursor = cursor.parent().ok_or_else(|| {
                            HostError::known(ErrorCategory::Permission, "directory has no parent")
                        })?;
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            for dir in missing_dirs.into_iter().rev() {
                ctx.check()?;
                admitted(host, &dir)?;
                fs::create_dir(&dir)?;
            }
            Ok(())
        })
        .await
    }

    async fn rename(&self, ctx: &OpContext, from: &Path, to: &Path) -> Result<()> {
        ctx.check()?;
        let from = from.to_path_buf();
        let to = to.to_path_buf();
        self.filesystem_work(ctx, true, move |host, ctx| {
            let src = admitted(host, &from)?;
            let dst = admitted(host, &to)?;
            if src == host.root || dst == host.root {
                return Err(HostError::known(
                    ErrorCategory::Permission,
                    "cannot rename workspace root",
                ));
            }
            let src_meta = fs::symlink_metadata(&src)?;
            if crate::paths::reparse(&src_meta) {
                return Err(HostError::known(
                    ErrorCategory::Permission,
                    "cannot rename symlink or reparse point",
                ));
            }
            if src_meta.is_file() {
                crate::workspace::open_regular(&src).map_err(tool_error)?;
            } else if !src_meta.is_dir() {
                return Err(HostError::unsupported_known("filesystem.special-file"));
            }
            verify_admitted_parent_dir(host, &dst)?;
            if let Ok(dst_meta) = fs::symlink_metadata(&dst) {
                if crate::paths::reparse(&dst_meta) {
                    return Err(HostError::known(
                        ErrorCategory::Permission,
                        "cannot overwrite symlink or reparse point",
                    ));
                }
                if dst_meta.is_dir() {
                    if !src_meta.is_dir() {
                        return Err(HostError::known(
                            ErrorCategory::Conflict,
                            "cannot overwrite a directory with a file",
                        ));
                    }
                } else if dst_meta.is_file() {
                    if src_meta.is_dir() {
                        return Err(HostError::known(
                            ErrorCategory::Conflict,
                            "cannot overwrite a file with a directory",
                        ));
                    }
                    let dst_file = crate::workspace::open_regular(&dst).map_err(tool_error)?;
                    #[cfg(windows)]
                    if dst_file.metadata()?.permissions().readonly() {
                        return Err(HostError::known(
                            ErrorCategory::Permission,
                            "destination is read-only",
                        ));
                    }
                } else {
                    return Err(HostError::unsupported_known("filesystem.special-file"));
                }
            }
            ctx.check()?;
            if admitted(host, &from)? != src || admitted(host, &to)? != dst {
                return Err(HostError::known(
                    ErrorCategory::Permission,
                    "rename path admission changed",
                ));
            }
            fs::rename(&src, &dst)?;
            host.resources.disarm_temp(&src);
            Ok(())
        })
        .await
    }

    async fn remove(&self, ctx: &OpContext, path: &Path, recursive: bool) -> Result<()> {
        ctx.check()?;
        let path = path.to_path_buf();
        self.filesystem_work(ctx, true, move |host, ctx| {
            let target = admitted(host, &path)?;
            if target == host.root {
                return Err(HostError::known(
                    ErrorCategory::Permission,
                    "cannot remove workspace root",
                ));
            }
            let meta = fs::symlink_metadata(&target)?;
            if crate::paths::reparse(&meta) {
                return Err(HostError::known(
                    ErrorCategory::Permission,
                    "cannot remove symlink or reparse point",
                ));
            }
            if meta.is_file() {
                let file = crate::workspace::open_regular(&target).map_err(tool_error)?;
                #[cfg(windows)]
                if file.metadata()?.permissions().readonly() {
                    return Err(HostError::known(
                        ErrorCategory::Permission,
                        "target file is read-only",
                    ));
                }
                drop(file);
                ctx.check()?;
                fs::remove_file(&target)?;
                return Ok(());
            }
            if !meta.is_dir() {
                return Err(HostError::unsupported_known("filesystem.special-file"));
            }
            if !recursive {
                fs::remove_dir(&target)?;
                return Ok(());
            }
            let mut dirs = Vec::new();
            let mut files = Vec::new();
            validate_remove_tree(host, ctx, &target, &mut dirs, &mut files)?;
            for file_path in files {
                ctx.check()?;
                #[cfg(windows)]
                if fs::symlink_metadata(&file_path)?.permissions().readonly() {
                    return Err(HostError::known(
                        ErrorCategory::Permission,
                        "target file is read-only",
                    ));
                }
                fs::remove_file(&file_path)?;
            }
            for dir_path in dirs.into_iter().rev() {
                ctx.check()?;
                fs::remove_dir(&dir_path)?;
            }
            Ok(())
        })
        .await
    }

    async fn create_temp(&self, ctx: &OpContext, dir: &Path) -> Result<(PathBuf, FileHandle)> {
        ctx.check()?;
        let dir = dir.to_path_buf();
        self.filesystem_work(ctx, true, move |host, ctx| {
            let admitted_dir = admitted(host, &dir)?;
            let meta = fs::symlink_metadata(&admitted_dir)?;
            if crate::paths::reparse(&meta) || !meta.is_dir() {
                return Err(HostError::known(
                    ErrorCategory::Permission,
                    "temporary directory must be an ordinary directory",
                ));
            }
            let staged = tempfile::Builder::new()
                .prefix(".microcrab-tmp-")
                .tempfile_in(&admitted_dir)?;
            let (file, temp_path) = staged
                .keep()
                .map_err(|error| HostError::from(error.error))?;
            let returned_path = PathBuf::from(
                crate::paths::returned_text(&host.root, &temp_path).map_err(tool_error)?,
            );
            let handle = host.resources.insert_file_with_access(
                file,
                temp_path.clone(),
                ctx.clone(),
                FileAccess {
                    readable: true,
                    writable: true,
                    append: false,
                    temp_cleanup_path: Some(temp_path),
                },
            )?;
            Ok((returned_path, handle))
        })
        .await
    }

    async fn close(&self, ctx: &OpContext, handle: FileHandle) -> Result<()> {
        // Resource release remains available after cancellation/deadline. It does
        // not admit new filesystem access and still validates principal ownership.
        let resources = self.resources.clone();
        let ctx = ctx.clone();
        tokio::task::spawn_blocking(move || resources.close_file(&ctx, handle))
            .await
            .map_err(|error| {
                HostError::new(
                    ErrorCategory::Io,
                    format!("file close worker failed: {error}"),
                )
                .with_public_reason("file close worker failed")
            })?
    }

    async fn atomic_write(&self, ctx: &OpContext, path: &Path, data: Bytes) -> Result<()> {
        ctx.check()?;
        let path = path.to_path_buf();
        self.filesystem_work(ctx, true, move |host, ctx| {
            let destination = admitted(host, &path)?;
            if destination == host.root {
                return Err(HostError::known(
                    ErrorCategory::Permission,
                    "cannot replace workspace root",
                ));
            }
            let permissions = match fs::symlink_metadata(&destination) {
                Ok(_) => Some(
                    crate::workspace::open_regular(&destination)
                        .map_err(tool_error)?
                        .metadata()?
                        .permissions(),
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => return Err(error.into()),
            };
            #[cfg(windows)]
            if permissions.as_ref().is_some_and(fs::Permissions::readonly) {
                return Err(HostError::known(
                    ErrorCategory::Permission,
                    "destination is read-only",
                ));
            }
            let parent = destination
                .parent()
                .ok_or_else(|| failure("destination has no parent"))?;
            let mut staged = tempfile::Builder::new()
                .prefix(".microcrab-write-")
                .tempfile_in(parent)?;
            for chunk in data.chunks(8192) {
                ctx.check()?;
                staged.write_all(chunk)?;
            }
            if let Some(permissions) = permissions {
                staged.as_file().set_permissions(permissions)?;
            }
            staged.as_file().sync_all()?;
            if admitted(host, &path)? != destination {
                return Err(HostError::known(
                    ErrorCategory::Permission,
                    "destination admission changed",
                ));
            }
            // Close before publication. TempPath owns removal on all failures,
            // including dropped callers; persist is the sole commit boundary.
            let temporary = staged.into_temp_path();
            ctx.check()?;
            temporary
                .persist(&destination)
                .map_err(|error| HostError::from(error.error))?;
            Ok(())
        })
        .await
    }
}
