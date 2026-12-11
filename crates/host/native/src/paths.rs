//! Ordinary-file path admission and Shell cwd validation.
//! Access control relies on OS user/ACL permissions; NativeHost enforces only
//! universal syntax, Windows device/ADS safety, symlink non-traversal, and
//! relative non-symlink Shell working directories.
use microcrab_host_api::ToolError;
use std::{
    fs,
    path::{Component, Path, PathBuf},
};

pub(crate) use microcrab_host_api::UNRESTRICTED_FILESYSTEM_DESCRIPTION as DESCRIPTION;

pub(crate) fn returned<'a>(root: &Path, path: &'a Path) -> &'a Path {
    path.strip_prefix(root).unwrap_or(path)
}

pub(crate) fn returned_text(root: &Path, path: &Path) -> Result<String, ToolError> {
    let text = returned(root, path)
        .to_str()
        .ok_or_else(|| ToolError::invalid_request("path must be Unicode"))?;
    #[cfg(windows)]
    let text = if let Some(unc) = text.strip_prefix(r"\\?\UNC\") {
        format!("//{}", unc.replace('\\', "/"))
    } else {
        text.strip_prefix(r"\\?\")
            .unwrap_or(text)
            .replace('\\', "/")
    };
    #[cfg(not(windows))]
    let text = text.to_owned();
    Ok(text)
}

/// Admit components before parent traversal: link/../file and NUL/../file
/// cannot erase safety violations. Resolves relative paths from `root` and
/// absolute paths from their volume/share root without blocking OS-permitted locations.
pub(crate) fn admit(root: &Path, requested: &Path) -> Result<PathBuf, ToolError> {
    let text = requested
        .to_str()
        .ok_or_else(|| ToolError::invalid_request("path must be Unicode"))?;
    if text.is_empty() || text.len() > 32_768 || text.contains('\0') || text.starts_with(r"\\.\") {
        return Err(ToolError::invalid_request("unsupported file path"));
    }
    let mut components = requested.components().peekable();
    let mut path = if requested.is_absolute() {
        let mut anchor = PathBuf::new();
        if let Some(Component::Prefix(prefix)) = components.peek().copied() {
            #[cfg(windows)]
            if !matches!(
                prefix.kind(),
                std::path::Prefix::Disk(_)
                    | std::path::Prefix::UNC(_, _)
                    | std::path::Prefix::VerbatimDisk(_)
                    | std::path::Prefix::VerbatimUNC(_, _)
            ) {
                return Err(ToolError::invalid_request("unsupported file path"));
            }
            anchor.push(prefix.as_os_str());
            components.next();
        }
        if !matches!(components.next(), Some(Component::RootDir)) {
            return Err(ToolError::PathOutsideRoot);
        }
        anchor.push(std::path::MAIN_SEPARATOR_STR);
        fs::canonicalize(anchor)?
    } else {
        resolve_within(root, Path::new("."))?
    };
    let anchor: PathBuf = path
        .components()
        .take_while(|part| matches!(part, Component::Prefix(_) | Component::RootDir))
        .collect();
    let anchor = fs::canonicalize(anchor)?;
    let anchor_meta = fs::symlink_metadata(&anchor)?;
    if !anchor_meta.is_dir() {
        return Err(ToolError::invalid_request(
            "workspace root is not a directory",
        ));
    }
    if reparse(&anchor_meta) {
        return Err(ToolError::invalid_request(
            "workspace root is a disallowed symlink or reparse point",
        ));
    }
    for component in components {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if path == anchor || !path.pop() {
                    return Err(ToolError::PathOutsideRoot);
                }
            }
            Component::Normal(name) => {
                validate_name(name)?;
                path.push(name);
                match fs::symlink_metadata(&path) {
                    Ok(metadata) => {
                        if reparse(&metadata) {
                            return Err(microcrab_host_api::HostError::known(
                                microcrab_host_api::ErrorCategory::Permission,
                                "target path contains a disallowed symlink or reparse point",
                            )
                            .into());
                        }
                        let canonical = fs::canonicalize(&path)?;
                        if !canonical.starts_with(&anchor) {
                            return Err(ToolError::PathOutsideRoot);
                        }
                        path = canonical;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                }
            }
            _ => return Err(ToolError::invalid_request("unsupported file path")),
        }
    }
    Ok(path)
}

/// Shell/Command working directory must be relative to `root` (or omitted) and
/// must never traverse `..` outside `root` or cross any symlink/reparse point.
pub(crate) fn admit_shell_cwd(root: &Path, requested: Option<&Path>) -> Result<PathBuf, ToolError> {
    let root_meta = fs::symlink_metadata(root)?;
    if !root_meta.is_dir() {
        return Err(ToolError::invalid_request(
            "workspace root is not a directory",
        ));
    }
    if reparse(&root_meta) {
        return Err(ToolError::invalid_request(
            "workspace root is a disallowed symlink or reparse point",
        ));
    }
    if fs::canonicalize(root)? != root {
        return Err(ToolError::invalid_request(
            "workspace root is not canonical",
        ));
    }
    let Some(requested) = requested else {
        return Ok(root.to_path_buf());
    };
    let text = requested
        .to_str()
        .ok_or_else(|| ToolError::invalid_request("cwd must be Unicode"))?;
    if text.is_empty() || text.len() > 32_768 || text.contains('\0') || text.starts_with(r"\\.\") {
        return Err(ToolError::invalid_request("unsupported shell cwd"));
    }
    if requested.is_absolute() {
        return Err(ToolError::CwdOutsideRoot);
    }
    let mut path = root.to_path_buf();
    let mut depth: usize = 0;
    for component in requested.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if depth == 0 {
                    return Err(ToolError::CwdOutsideRoot);
                }
                path.pop();
                depth -= 1;
            }
            Component::Normal(name) => {
                validate_name(name)?;
                path.push(name);
                let metadata = fs::symlink_metadata(&path)?;
                if reparse(&metadata) {
                    return Err(microcrab_host_api::HostError::known(
                        microcrab_host_api::ErrorCategory::Permission,
                        "shell working directory contains a disallowed symlink or reparse point",
                    )
                    .into());
                }
                let canonical = fs::canonicalize(&path)?;
                if !canonical.starts_with(root) {
                    return Err(ToolError::CwdOutsideRoot);
                }
                path = canonical;
                depth += 1;
            }
            Component::Prefix(_) | Component::RootDir => return Err(ToolError::CwdOutsideRoot),
        }
    }
    let final_meta = fs::symlink_metadata(&path)?;
    if reparse(&final_meta) {
        return Err(microcrab_host_api::HostError::known(
            microcrab_host_api::ErrorCategory::Permission,
            "shell working directory contains a disallowed symlink or reparse point",
        )
        .into());
    }
    if !final_meta.is_dir() {
        return Err(microcrab_host_api::HostError::known(
            microcrab_host_api::ErrorCategory::Conflict,
            "cwd must be a directory",
        )
        .into());
    }
    Ok(path)
}

pub(crate) fn reparse(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

/// Resolve `requested` strictly within `anchor` without following symlinks/reparse points.
pub(crate) fn resolve_within(anchor: &Path, requested: &Path) -> Result<PathBuf, ToolError> {
    let text = requested
        .to_str()
        .ok_or_else(|| ToolError::invalid_request("path must be Unicode"))?;
    if text.is_empty() || text.len() > 32_768 || text.contains('\0') || text.starts_with(r"\\.\") {
        return Err(ToolError::invalid_request("unsupported file path"));
    }
    #[cfg(windows)]
    let ordinary_anchor = {
        let anchor_text = anchor.to_string_lossy();
        if let Some(unc) = anchor_text.strip_prefix(r"\\?\UNC\") {
            PathBuf::from(format!(r"\\{}", unc))
        } else if let Some(path) = anchor_text.strip_prefix(r"\\?\") {
            PathBuf::from(path)
        } else {
            anchor.to_path_buf()
        }
    };
    let relative = if requested.is_absolute() {
        #[cfg(windows)]
        let relative = requested
            .strip_prefix(anchor)
            .or_else(|_| requested.strip_prefix(&ordinary_anchor));
        #[cfg(not(windows))]
        let relative = requested.strip_prefix(anchor);
        relative.map_err(|_| ToolError::PathOutsideRoot)?
    } else {
        requested
    };
    let anchor_meta = fs::symlink_metadata(anchor)?;
    if !anchor_meta.is_dir() {
        return Err(ToolError::invalid_request(
            "workspace root is not a directory",
        ));
    }
    if reparse(&anchor_meta) {
        return Err(ToolError::invalid_request(
            "workspace root is a disallowed symlink or reparse point",
        ));
    }
    if fs::canonicalize(anchor)? != anchor {
        return Err(ToolError::invalid_request(
            "workspace root is not canonical",
        ));
    }
    let mut path = anchor.to_path_buf();
    for component in relative.components() {
        let name = match component {
            Component::CurDir => continue,
            Component::Normal(name) => name,
            _ => return Err(ToolError::PathOutsideRoot),
        };
        validate_name(name)?;
        path.push(name);
        match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                if reparse(&metadata) {
                    return Err(microcrab_host_api::HostError::known(
                        microcrab_host_api::ErrorCategory::Permission,
                        "target path contains a disallowed symlink or reparse point",
                    )
                    .into());
                }
                let canonical = fs::canonicalize(&path)?;
                if !canonical.starts_with(anchor) {
                    return Err(ToolError::PathOutsideRoot);
                }
                path = canonical;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(path)
}

fn validate_name(name: &std::ffi::OsStr) -> Result<(), ToolError> {
    let name = name
        .to_str()
        .ok_or_else(|| ToolError::invalid_request("path must be Unicode"))?;
    if !microcrab_host_api::is_portable_file_name(name) {
        return Err(ToolError::invalid_request("unsupported file path"));
    }
    Ok(())
}

/// Admit a directory entry for metadata-only link enumeration. Its parent still
/// uses ordinary admission; the final node is never canonicalized or followed.
pub(crate) fn admit_link_node(root: &Path, requested: &Path) -> Result<PathBuf, ToolError> {
    if requested.as_os_str().len() > 32_768 {
        return Err(ToolError::invalid_request("unsupported file path"));
    }
    let parent = requested.parent().ok_or(ToolError::PathOutsideRoot)?;
    let parent = admit(root, parent)?;
    let name = requested.file_name().ok_or(ToolError::PathOutsideRoot)?;
    validate_name(name)?;
    Ok(parent.join(name))
}

/// Only symbolic links and junctions are link nodes. Other Windows reparse
/// points remain unsupported; querying the opened node never opens its target.
pub(crate) fn link_node(path: &Path, metadata: &fs::Metadata) -> Result<bool, ToolError> {
    if !reparse(metadata) {
        return Ok(false);
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Ok(metadata.file_type().is_symlink())
    }
    #[cfg(windows)]
    {
        use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
        #[repr(C)]
        struct AttributeTag {
            attributes: u32,
            tag: u32,
        }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetFileInformationByHandleEx(
                handle: *mut std::ffi::c_void,
                class: i32,
                information: *mut std::ffi::c_void,
                size: u32,
            ) -> i32;
        }
        // Zero desired access queries metadata only. OPEN_REPARSE_POINT opens
        // the node itself; BACKUP_SEMANTICS also permits directory junctions.
        let file = fs::OpenOptions::new()
            .access_mode(0)
            .custom_flags(0x0020_0000 | 0x0200_0000)
            .open(path)?;
        let mut information = std::mem::MaybeUninit::<AttributeTag>::uninit();
        // SAFETY: the handle is live, the ABI matches kernel32, class 9 is
        // FileAttributeTagInfo, and the buffer has the exact C structure size.
        if unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                9,
                information.as_mut_ptr().cast(),
                std::mem::size_of::<AttributeTag>() as u32,
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: the successful call initialized the entire AttributeTag buffer.
        let information = unsafe { information.assume_init() };
        Ok(information.attributes & 0x400 != 0
            && matches!(information.tag, 0xA000_000C | 0xA000_0003))
    }
}

pub(crate) fn cancelled(token: &tokio_util::sync::CancellationToken) -> Result<(), ToolError> {
    if token.is_cancelled() {
        Err(ToolError::Cancelled)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalid_root_device_and_shell_cwd_rules_remain_distinct() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        fs::write(
            root.join("not-directory"),
            "body must not enter diagnostics",
        )
        .unwrap();
        let error = resolve_within(&root.join("not-directory"), Path::new("child")).unwrap_err();
        assert_eq!(
            error.public_reason(),
            Some("workspace root is not a directory")
        );
        // .microcrab is no longer hardcoded as protected by NativeHost.
        fs::create_dir_all(root.join(".microcrab")).unwrap();
        assert_eq!(
            admit(&root, Path::new(".microcrab/file")).unwrap(),
            root.join(".microcrab").join("file")
        );
        // Shell cwd rejects absolute paths and parent traversal outside root.
        assert!(matches!(
            admit_shell_cwd(&root, Some(Path::new("../outside"))),
            Err(ToolError::CwdOutsideRoot)
        ));
        assert!(matches!(
            admit_shell_cwd(&root, Some(&root)),
            Err(ToolError::CwdOutsideRoot)
        ));
        // Ordinary files may resolve outside root when OS permits.
        let outside = admit(&root, Path::new("../outside")).unwrap();
        assert_eq!(outside, root.parent().unwrap().join("outside"));
    }
}
