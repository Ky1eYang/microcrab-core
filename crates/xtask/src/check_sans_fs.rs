//! Read-only two-tier Sans-FS and relocated-domain checks for Core runtime crates.
//! Tier 1 (`SANS_FS_ROOTS`, 9 runtime crates): zero direct FS I/O (`std::fs`, `tokio::fs`,
//! `tempfile`) and zero retired storage/sync tokens.
//! Tier 2 (`NO_STD_PATH_ROOTS`, `storage` and `creator`): additionally zero
//! `std::path::{Path, PathBuf}` types; `protocol`/`session` retain Host path value types
//! to keep `microcrab-session 0.7.1` public APIs stable.
use std::{error::Error, fs, path::Path};

const SANS_FS_ROOTS: &[&str] = &[
    "crates/shared/protocol/src",
    "crates/shared/permission/src",
    "crates/auditor/src",
    "crates/transport/common/src",
    "crates/transport/generate/src",
    "crates/transport/decision/src",
    "crates/session/src",
    "crates/storage/src",
    "crates/creator/src",
];

const NO_STD_PATH_ROOTS: &[&str] = &["crates/storage/src", "crates/creator/src"];

const RETIRED_PATHS: &[&str] = &[
    "crates/creator/src/paths.rs",
    "crates/storage/src/history/memory.rs",
    "crates/storage/src/configuration.rs",
    "crates/storage/src/dialogue_reply.rs",
    "crates/storage/src/directory.rs",
    "crates/storage/src/directory",
    "crates/storage/src/execution.rs",
    "crates/storage/src/library.rs",
    "crates/storage/src/library",
    "crates/storage/src/teamwork.rs",
    "crates/storage/src/teamwork",
];

const FORBIDDEN_LEGACY_TOKENS: &[&str] = &[
    "HistoryBackend",
    "AuditProvider",
    "AuditStore",
    "AuditSource",
    "DisplayProvider",
    "DisplayStore",
    "DisplaySource",
    "UsageStore",
    "block_on_sync",
    "DirectoryPort",
    "ExecutionPinPort",
    "OwnerStorePort",
    "StorageInstance",
];

pub(crate) fn run(root: &Path) -> Result<(), Box<dyn Error>> {
    let mut errors = Vec::new();
    check_manifests(root, &mut errors)?;
    for rel in RETIRED_PATHS {
        if root.join(rel).exists() {
            errors.push(format!(
                "{rel}: relocated/retired path must not exist in microcrab-core"
            ));
        }
    }
    let mut files_checked = 0usize;
    let mut path_checked = 0usize;
    for rel_root in SANS_FS_ROOTS {
        let dir = root.join(rel_root);
        let mut sources = Vec::new();
        collect(&dir, &dir, &mut sources)?;
        sources.sort_by(|left, right| left.0.cmp(&right.0));
        let forbid_std_path = NO_STD_PATH_ROOTS.contains(rel_root);
        for (rel_file, text) in &sources {
            if is_test_source(rel_file) {
                continue;
            }
            files_checked += 1;
            if forbid_std_path {
                path_checked += 1;
            }
            check_source(
                &format!("{rel_root}/{rel_file}"),
                text,
                forbid_std_path,
                &mut errors,
            );
        }
    }
    if !errors.is_empty() {
        return Err(format!("Sans-FS architecture check failed:\n{}", errors.join("\n")).into());
    }
    println!(
        "Sans-FS check passed ({files_checked} runtime production files: zero direct FS I/O; {path_checked} storage/creator files: zero std::path::Path/PathBuf)."
    );
    Ok(())
}

fn check_manifests(root: &Path, errors: &mut Vec<String>) -> Result<(), Box<dyn Error>> {
    let workspace_toml = fs::read_to_string(root.join("Cargo.toml"))?;
    for line in workspace_toml.lines() {
        let code = line.split('#').next().unwrap_or("").trim();
        if code.starts_with("tokio ") && code.contains("\"fs\"") {
            errors.push(
                "Cargo.toml: workspace tokio dependency must not enable \"fs\"".into(),
            );
        }
    }

    let creator_toml = fs::read_to_string(root.join("crates/creator/Cargo.toml"))?;
    let creator_deps = dependencies_section(&creator_toml);
    if creator_deps.contains("tempfile") {
        errors.push(
            "crates/creator/Cargo.toml: tempfile is forbidden in [dependencies]".into(),
        );
    }

    let embed_toml = fs::read_to_string(root.join("crates/embed/Cargo.toml"))?;
    let embed_deps = dependencies_section(&embed_toml);
    let host_native_line = embed_deps
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .find(|l| l.starts_with("microcrab-host-native"));
    if !host_native_line.is_some_and(|l| l.contains("optional = true")) {
        errors.push(
            "crates/embed/Cargo.toml: microcrab-host-native must be optional = true in [dependencies]"
                .into(),
        );
    }
    Ok(())
}

fn dependencies_section(manifest: &str) -> &str {
    let Some(start) = manifest.find("[dependencies]") else {
        return "";
    };
    let rest = &manifest[start + "[dependencies]".len()..];
    let end = rest.find("\n[").unwrap_or(rest.len());
    &rest[..end]
}

fn collect(
    root: &Path,
    directory: &Path,
    sources: &mut Vec<(String, String)>,
) -> Result<(), Box<dyn Error>> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let path = entry.path();
        if kind.is_symlink() {
            return Err(format!("{}: source links are unsupported", path.display()).into());
        }
        if kind.is_dir() {
            collect(root, &path, sources)?;
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            sources.push((
                path.strip_prefix(root)?
                    .to_string_lossy()
                    .replace('\\', "/"),
                fs::read_to_string(&path)?,
            ));
        }
    }
    Ok(())
}

fn is_test_source(path: &str) -> bool {
    path == "tests.rs"
        || path.ends_with("/tests.rs")
        || path.ends_with("_tests.rs")
        || path.split('/').any(|part| part == "tests")
}

fn strip_cfg_test_items(tokens: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(tokens.len());
    let mut i = 0;
    while i < tokens.len() {
        if i + 6 < tokens.len()
            && tokens[i] == "#"
            && tokens[i + 1] == "["
            && tokens[i + 2] == "cfg"
            && tokens[i + 3] == "("
            && tokens[i + 4] == "test"
            && tokens[i + 5] == ")"
            && tokens[i + 6] == "]"
        {
            i += 7;
            // Skip any immediately chained attributes before the test item.
            while i + 1 < tokens.len() && tokens[i] == "#" && tokens[i + 1] == "[" {
                let mut depth = 0usize;
                while i < tokens.len() {
                    if tokens[i] == "[" {
                        depth += 1;
                    } else if tokens[i] == "]" {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            i += 1;
                            break;
                        }
                    }
                    i += 1;
                }
            }
            // Skip the annotated item: balanced `{ ... }` block or up to `;`.
            let mut depth = 0usize;
            while i < tokens.len() {
                match tokens[i].as_str() {
                    "{" => {
                        depth += 1;
                        i += 1;
                    }
                    "}" => {
                        i += 1;
                        if depth <= 1 {
                            break;
                        }
                        depth -= 1;
                    }
                    ";" if depth == 0 => {
                        i += 1;
                        break;
                    }
                    _ => i += 1,
                }
            }
            continue;
        }
        out.push(tokens[i].clone());
        i += 1;
    }
    out
}

fn check_source(label: &str, text: &str, forbid_std_path: bool, errors: &mut Vec<String>) {
    let raw = crate::check_session::tokens(text);
    let toks = strip_cfg_test_items(&raw);
    for (i, tok) in toks.iter().enumerate() {
        if tok == "tempfile" {
            errors.push(format!("{label}: forbidden tempfile usage in production code"));
        }
        if FORBIDDEN_LEGACY_TOKENS.contains(&tok.as_str()) {
            errors.push(format!(
                "{label}: forbidden legacy sync storage token `{tok}` in production code"
            ));
        }
        if matches!(tok.as_str(), "std" | "tokio")
            && toks.get(i + 1).is_some_and(|t| t == "::")
            && toks.get(i + 2).is_some_and(|t| t == "fs")
        {
            errors.push(format!("{label}: forbidden {tok}::fs in production code"));
        }
        if forbid_std_path
            && tok == "std"
            && toks.get(i + 1).is_some_and(|t| t == "::")
            && toks.get(i + 2).is_some_and(|t| t == "path")
        {
            errors.push(format!("{label}: forbidden std::path in production code"));
        }
        if tok == "use"
            && toks.get(i + 1).is_some_and(|t| t == "std" || t == "tokio")
            && toks.get(i + 2).is_some_and(|t| t == "::")
            && toks.get(i + 3).is_some_and(|t| t == "{")
        {
            let owner = &toks[i + 1];
            let mut j = i + 4;
            let mut depth = 1usize;
            while j < toks.len() && depth > 0 {
                match toks[j].as_str() {
                    "{" => depth += 1,
                    "}" => depth -= 1,
                    "fs" if depth == 1 => {
                        errors.push(format!(
                            "{label}: forbidden {owner}::{{fs}} import in production code"
                        ));
                    }
                    "path" if depth == 1 && owner == "std" && forbid_std_path => {
                        errors.push(format!(
                            "{label}: forbidden std::{{path}} import in production code"
                        ));
                    }
                    _ => {}
                }
                j += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sans_fs_guard_ignores_cfg_test_and_catches_production_fs_and_path() {
        let mut errors = Vec::new();
        let src = r#"
            pub fn pure() -> usize { 1 }
            #[cfg(test)]
            mod tests {
                use tempfile::tempdir;
                #[test]
                fn ok() { let _ = std::fs::read("x"); let _ = tempdir(); }
            }
        "#;
        check_source("sample.rs", src, true, &mut errors);
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");

        let bad = r#"
            use std::{io, fs::File, path::PathBuf};
            pub fn read() { let _ = std::fs::read("x"); let _ = std::path::Path::new("y"); }
        "#;
        check_source("bad.rs", bad, true, &mut errors);
        assert!(errors.iter().any(|e| e.contains("std::fs")));
        assert!(errors.iter().any(|e| e.contains("std::path")));
        assert!(errors.iter().any(|e| e.contains("std::{fs}")));
        assert!(errors.iter().any(|e| e.contains("std::{path}")));
    }
}
