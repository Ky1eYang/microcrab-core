//! Standard agent, host, auxiliary and session Component Model contract constants and deterministic WIT staging.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub const ABI_VERSION: &str = "0.13.3";
pub const AUXILIARY_ABI_VERSION: &str = "0.12.0";
pub const AGENT_PACKAGE: &str = "microcrab:agent";
pub const AUXILIARY_PACKAGE: &str = "microcrab:auxiliary";
pub const HOST_PACKAGE: &str = "microcrab:host";
pub const SESSION_PACKAGE: &str = "microcrab:session";

pub const ESSENTIAL_WORLD_NAME: &str = "essential";
pub const MUTATION_INTERFACE_NAME: &str = "mutation";
pub const TOOL_CONTENT_INTERFACE_NAME: &str = "tool-content";
pub const FRAMED_INVOKE_INTERFACE_NAME: &str = "framed-invoke";
pub const LIFECYCLE_INTERFACE_NAME: &str = "lifecycle";
pub const ROUND_INTERFACE_NAME: &str = "round";
pub const COLLABORATION_INTERFACE_NAME: &str = "collaboration";
pub const SLASH_INTERFACE_NAME: &str = "slash";

pub const HOST_INFO_INTERFACE: &str = "microcrab:host/host-info@0.2.0";
pub const HOST_PROCESS_INTERFACE: &str = "microcrab:host/process@0.2.0";
pub const HOST_FS_INTERFACE: &str = "microcrab:host/fs@0.2.0";
pub const HOST_FS_ASYNC_INTERFACE: &str = "microcrab:host/fs-async@0.2.0";
pub const HOST_NET_INTERFACE: &str = "microcrab:host/net@0.2.0";
pub const SESSION_TYPES_INTERFACE: &str = "microcrab:session/types@0.6.0";
pub const SESSION_INTERFACE: &str = "microcrab:session/session@0.6.0";
pub const ESSENTIAL_WORLD: &str = "microcrab:agent/essential@0.13.3";
pub const MUTATION_INTERFACE: &str = "microcrab:agent/mutation@0.13.3";
pub const TOOL_CONTENT_INTERFACE: &str = "microcrab:agent/tool-content@0.13.3";
pub const FRAMED_INVOKE_INTERFACE: &str = "microcrab:agent/framed-invoke@0.13.3";
pub const LIFECYCLE_INTERFACE: &str = "microcrab:agent/lifecycle@0.13.3";
pub const ROUND_INTERFACE: &str = "microcrab:agent/round@0.13.3";
pub const COLLABORATION_INTERFACE: &str = "microcrab:agent/collaboration@0.13.3";
pub const SLASH_INTERFACE: &str = "microcrab:agent/slash@0.13.3";
pub const AUX_FS_LISTER_INTERFACE: &str = "microcrab:auxiliary/fs-lister@0.12.0";
pub const AUX_MCP_INTERFACE: &str = "microcrab:auxiliary/mcp@0.12.0";
pub const AUX_NET_TRANSPORT_INTERFACE: &str = "microcrab:auxiliary/net-transport@0.12.0";
pub const AUX_PROCESS_INTERFACE: &str = "microcrab:auxiliary/process@0.12.0";
pub const AUX_VAULT_ABI_VERSION: &str = "0.12.1";
pub const AUX_VAULT_INTERFACE: &str = "microcrab:auxiliary/vault@0.12.1";
pub const EXECUTE_MODE: &str = "execute";

pub const AGENT_ESSENTIAL_WIT_SOURCE: &str = include_str!("../agent/essential.wit");
pub const AGENT_FRAMED_WIT_SOURCE: &str = include_str!("../agent/framed.wit");
pub const AGENT_MUTATION_WIT_SOURCE: &str = include_str!("../agent/mutation.wit");
pub const AGENT_LIFECYCLE_WIT_SOURCE: &str = include_str!("../agent/lifecycle.wit");
pub const AGENT_ROUND_WIT_SOURCE: &str = include_str!("../agent/round.wit");
pub const AGENT_COLLABORATION_WIT_SOURCE: &str = include_str!("../agent/collaboration.wit");
pub const AGENT_SLASH_WIT_SOURCE: &str = include_str!("../agent/slash.wit");
pub const AUX_FS_LISTER_WIT_SOURCE: &str = include_str!("../auxiliary/fs-lister.wit");
pub const AUX_MCP_WIT_SOURCE: &str = include_str!("../auxiliary/mcp.wit");
pub const AUX_NET_TRANSPORT_WIT_SOURCE: &str = include_str!("../auxiliary/net-transport.wit");
pub const AUX_PROCESS_WIT_SOURCE: &str = include_str!("../auxiliary/process.wit");
pub const AUX_VAULT_WIT_SOURCE: &str = include_str!("../auxiliary/vault.wit");
pub const HOST_WIT_SOURCE: &str = include_str!("../host/host.wit");
pub const SESSION_WIT_SOURCE: &str = include_str!("../session/session.wit");

const STAGED_SUBDIR: &str = "wit-agent-0.13.3";

/// Parse a strict `major.minor.patch` semantic version string without pre-release suffixes.
pub fn parse_semver(version: &str) -> Option<(u64, u64, u64)> {
    let mut parts = version.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Check SemVer compatibility where `candidate` must satisfy `runtime`:
/// - `0.y.z`: requires exact `0.y` and `candidate.patch <= runtime.patch`.
/// - `x.y.z` (`x >= 1`): requires exact `x` and `(candidate.minor, candidate.patch) <= (runtime.minor, runtime.patch)`.
pub fn is_compatible_version(candidate: &str, runtime: &str) -> bool {
    let (Some(cand), Some(rt)) = (parse_semver(candidate), parse_semver(runtime)) else {
        return false;
    };
    if rt.0 == 0 {
        cand.0 == 0 && cand.1 == rt.1 && cand.2 <= rt.2
    } else {
        cand.0 == rt.0 && (cand.1, cand.2) <= (rt.1, rt.2)
    }
}

/// Split `"<package>/<item>@<version>"` and check whether `<item>` matches `expected_interface`
/// within the SemVer compatibility range of `runtime_version`, returning the full original string.
pub fn match_package_interface<'a>(
    full_name: &'a str,
    package: &str,
    expected_interface: &str,
    runtime_version: &str,
) -> Option<&'a str> {
    let rest = full_name.strip_prefix(package)?.strip_prefix('/')?;
    let (iface, version) = rest.split_once('@')?;
    if iface == expected_interface && is_compatible_version(version, runtime_version) {
        Some(full_name)
    } else {
        None
    }
}

/// Match `"microcrab:agent/<expected_interface>@<version>"` dynamically against [`ABI_VERSION`].
pub fn match_agent_interface<'a>(full_name: &'a str, expected_interface: &str) -> Option<&'a str> {
    match_package_interface(full_name, AGENT_PACKAGE, expected_interface, ABI_VERSION)
}

/// Stage an owned world WIT source alongside all canonical MicroCrab WIT dependencies into `out_dir`.
///
/// Writes files only when their content changes so incremental build timestamps remain stable.
pub fn stage_world(world_wit_source: &str, out_dir: &Path) -> io::Result<PathBuf> {
    let staged = out_dir.join(STAGED_SUBDIR);
    let files: &[(&str, &str)] = &[
        ("world.wit", world_wit_source),
        ("deps/agent/essential.wit", AGENT_ESSENTIAL_WIT_SOURCE),
        ("deps/agent/framed.wit", AGENT_FRAMED_WIT_SOURCE),
        ("deps/agent/mutation.wit", AGENT_MUTATION_WIT_SOURCE),
        ("deps/agent/lifecycle.wit", AGENT_LIFECYCLE_WIT_SOURCE),
        ("deps/agent/round.wit", AGENT_ROUND_WIT_SOURCE),
        ("deps/agent/collaboration.wit", AGENT_COLLABORATION_WIT_SOURCE),
        ("deps/agent/slash.wit", AGENT_SLASH_WIT_SOURCE),
        ("deps/auxiliary/fs-lister.wit", AUX_FS_LISTER_WIT_SOURCE),
        ("deps/auxiliary/mcp.wit", AUX_MCP_WIT_SOURCE),
        (
            "deps/auxiliary/net-transport.wit",
            AUX_NET_TRANSPORT_WIT_SOURCE,
        ),
        ("deps/auxiliary/process.wit", AUX_PROCESS_WIT_SOURCE),
        ("deps/host/host.wit", HOST_WIT_SOURCE),
        ("deps/session/session.wit", SESSION_WIT_SOURCE),
    ];
    for (rel, content) in files {
        write_if_changed(&staged.join(rel), content.as_bytes())?;
    }
    // Stage additive `microcrab:auxiliary@0.12.1` only for worlds that reference it,
    // so existing `0.12.0`-only guests keep unmangled `microcrab::auxiliary::*` bindings
    // in `wit-bindgen`.
    let needs_aux_0_12_1 = world_references_vault_aux(world_wit_source);
    let vault_dir = staged.join("deps/auxiliary-0.12.1");
    let vault_dest = vault_dir.join("vault.wit");
    if needs_aux_0_12_1 {
        write_if_changed(&vault_dest, AUX_VAULT_WIT_SOURCE.as_bytes())?;
    } else if vault_dir.exists() {
        fs::remove_dir_all(&vault_dir)?;
    }
    Ok(staged)
}

fn strip_wit_comments(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let bytes = source.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push(' ');
        } else {
            let ch = source[i..].chars().next().expect("valid utf-8");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn contains_token_with_boundary(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    for (idx, _) in haystack.match_indices(needle) {
        let before_ok = idx == 0 || {
            let b = bytes[idx - 1];
            !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b':')
        };
        let end = idx + needle.len();
        let after_ok = end == bytes.len() || {
            let b = bytes[end];
            !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        };
        if before_ok && after_ok {
            return true;
        }
    }
    false
}

fn world_references_vault_aux(source: &str) -> bool {
    let stripped = strip_wit_comments(source);
    contains_token_with_boundary(&stripped, "microcrab:auxiliary/vault")
        || contains_token_with_boundary(&stripped, "microcrab:auxiliary@0.12.1")
}

/// Read `world_wit_path`, emit `cargo:rerun-if-changed`, and stage it alongside canonical WIT dependencies.
pub fn stage_from_file(world_wit_path: &Path, out_dir: &Path) -> io::Result<PathBuf> {
    println!("cargo:rerun-if-changed={}", world_wit_path.display());
    let world_source = fs::read_to_string(world_wit_path)?;
    stage_world(&world_source, out_dir)
}

fn write_if_changed(destination: &Path, content: &[u8]) -> io::Result<()> {
    let parent = destination
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "WIT destination parent"))?;
    fs::create_dir_all(parent)?;
    if fs::read(destination).ok().as_deref() != Some(content) {
        fs::write(destination, content)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()))
    }

    #[test]
    fn stage_world_writes_canonical_wit_tree_idempotently() {
        let out_dir = unique_temp_dir("microcrab-agent-wit-stage");
        let world_src = "package example:guest@0.1.0;\nworld demo {}\n";

        let staged = stage_world(world_src, &out_dir).expect("first stage");
        assert_eq!(staged, out_dir.join(STAGED_SUBDIR));
        assert_eq!(
            fs::read_to_string(staged.join("world.wit")).unwrap(),
            world_src
        );
        assert_eq!(
            fs::read_to_string(staged.join("deps/agent/essential.wit")).unwrap(),
            AGENT_ESSENTIAL_WIT_SOURCE
        );
        assert_eq!(
            fs::read_to_string(staged.join("deps/agent/framed.wit")).unwrap(),
            AGENT_FRAMED_WIT_SOURCE
        );
        assert_eq!(
            fs::read_to_string(staged.join("deps/agent/mutation.wit")).unwrap(),
            AGENT_MUTATION_WIT_SOURCE
        );
        assert_eq!(
            fs::read_to_string(staged.join("deps/agent/lifecycle.wit")).unwrap(),
            AGENT_LIFECYCLE_WIT_SOURCE
        );
        assert_eq!(
            fs::read_to_string(staged.join("deps/agent/round.wit")).unwrap(),
            AGENT_ROUND_WIT_SOURCE
        );
        assert_eq!(
            fs::read_to_string(staged.join("deps/agent/collaboration.wit")).unwrap(),
            AGENT_COLLABORATION_WIT_SOURCE
        );
        assert_eq!(
            fs::read_to_string(staged.join("deps/agent/slash.wit")).unwrap(),
            AGENT_SLASH_WIT_SOURCE
        );
        assert_eq!(
            fs::read_to_string(staged.join("deps/auxiliary/fs-lister.wit")).unwrap(),
            AUX_FS_LISTER_WIT_SOURCE
        );
        assert_eq!(
            fs::read_to_string(staged.join("deps/auxiliary/mcp.wit")).unwrap(),
            AUX_MCP_WIT_SOURCE
        );
        assert_eq!(
            fs::read_to_string(staged.join("deps/auxiliary/net-transport.wit")).unwrap(),
            AUX_NET_TRANSPORT_WIT_SOURCE
        );
        assert_eq!(
            fs::read_to_string(staged.join("deps/auxiliary/process.wit")).unwrap(),
            AUX_PROCESS_WIT_SOURCE
        );
        assert!(!staged.join("deps/auxiliary-0.12.1/vault.wit").exists());
        let vault_world = "package example:vault@0.1.0;\nworld demo { import microcrab:auxiliary/vault@0.12.1; }\n";
        let staged_vault = stage_world(vault_world, &out_dir).expect("vault stage");
        assert_eq!(
            fs::read_to_string(staged_vault.join("deps/auxiliary-0.12.1/vault.wit")).unwrap(),
            AUX_VAULT_WIT_SOURCE
        );
        // Re-staging a 0.12.0-only world removes stale 0.12.1 staging cleanly.
        let _ = stage_world(world_src, &out_dir).expect("non-vault restage");
        assert!(!staged.join("deps/auxiliary-0.12.1/vault.wit").exists());
        assert_eq!(
            fs::read_to_string(staged.join("deps/host/host.wit")).unwrap(),
            HOST_WIT_SOURCE
        );
        assert_eq!(
            fs::read_to_string(staged.join("deps/session/session.wit")).unwrap(),
            SESSION_WIT_SOURCE
        );

        let world_meta_before = fs::metadata(staged.join("world.wit"))
            .unwrap()
            .modified()
            .unwrap();
        let staged_again = stage_world(world_src, &out_dir).expect("repeat stage");
        assert_eq!(staged_again, staged);
        let world_meta_after = fs::metadata(staged.join("world.wit"))
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(world_meta_before, world_meta_after);

        let _ = fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn semver_compatibility_matches_dynamically_for_pre_and_post_v1() {
        assert_eq!(parse_semver("0.12.3"), Some((0, 12, 3)));
        assert_eq!(parse_semver("0.12"), None);
        assert_eq!(parse_semver("0.12.0-alpha"), None);

        // Pre-1.0: same 0.y and candidate patch <= runtime patch
        assert!(is_compatible_version("0.12.0", "0.12.0"));
        assert!(is_compatible_version("0.12.0", "0.12.2"));
        assert!(is_compatible_version("0.12.2", "0.12.2"));
        assert!(!is_compatible_version("0.12.3", "0.12.2"));
        assert!(!is_compatible_version("0.11.0", "0.12.0"));
        assert!(!is_compatible_version("0.13.0", "0.12.0"));

        // Post-1.0: same major x and (minor, patch) <= runtime
        assert!(is_compatible_version("1.0.0", "1.2.1"));
        assert!(is_compatible_version("1.2.0", "1.2.1"));
        assert!(is_compatible_version("1.2.1", "1.2.1"));
        assert!(!is_compatible_version("1.2.2", "1.2.1"));
        assert!(!is_compatible_version("1.3.0", "1.2.1"));
        assert!(!is_compatible_version("2.0.0", "1.2.1"));

        // Dynamic matching against ABI_VERSION
        assert!(is_compatible_version("0.13.0", ABI_VERSION));
        assert!(is_compatible_version("0.13.1", ABI_VERSION));
        assert!(is_compatible_version("0.13.2", ABI_VERSION));
        assert!(is_compatible_version("0.13.3", ABI_VERSION));
        assert!(!is_compatible_version("0.13.4", ABI_VERSION));
        assert!(!is_compatible_version("0.14.0", ABI_VERSION));
        assert_eq!(
            match_agent_interface(SLASH_INTERFACE, SLASH_INTERFACE_NAME),
            Some(SLASH_INTERFACE)
        );
        assert_eq!(
            match_agent_interface(MUTATION_INTERFACE, MUTATION_INTERFACE_NAME),
            Some(MUTATION_INTERFACE)
        );
        assert_eq!(
            match_agent_interface("microcrab:agent/mutation@0.13.0", MUTATION_INTERFACE_NAME),
            Some("microcrab:agent/mutation@0.13.0")
        );
        assert_eq!(
            match_agent_interface("microcrab:agent/round@0.13.1", ROUND_INTERFACE_NAME),
            Some("microcrab:agent/round@0.13.1")
        );
        assert_eq!(
            match_agent_interface(COLLABORATION_INTERFACE, COLLABORATION_INTERFACE_NAME),
            Some(COLLABORATION_INTERFACE)
        );
        assert_eq!(
            match_agent_interface("microcrab:agent/mutation@0.11.0", MUTATION_INTERFACE_NAME),
            None
        );
        assert_eq!(
            match_agent_interface("microcrab:agent/lifecycle@0.13.1", MUTATION_INTERFACE_NAME),
            None
        );
    }
}
