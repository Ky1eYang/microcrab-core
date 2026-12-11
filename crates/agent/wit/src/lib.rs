//! Standard agent, host and session Component Model contract constants and deterministic WIT staging.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub const ABI_VERSION: &str = "0.11.0";
pub const HOST_INFO_INTERFACE: &str = "microcrab:host/host-info@0.2.0";
pub const HOST_PROCESS_INTERFACE: &str = "microcrab:host/process@0.2.0";
pub const HOST_FS_INTERFACE: &str = "microcrab:host/fs@0.2.0";
pub const HOST_FS_ASYNC_INTERFACE: &str = "microcrab:host/fs-async@0.2.0";
pub const HOST_NET_INTERFACE: &str = "microcrab:host/net@0.2.0";
pub const SESSION_TYPES_INTERFACE: &str = "microcrab:session/types@0.6.0";
pub const SESSION_INTERFACE: &str = "microcrab:session/session@0.6.0";
pub const MUTATION_INTERFACE: &str = "microcrab:agent/mutation@0.11.0";
pub const TOOL_CONTENT_INTERFACE: &str = "microcrab:agent/tool-content@0.11.1";
pub const FRAMED_INVOKE_INTERFACE: &str = "microcrab:agent/framed-invoke@0.11.1";
pub const LIFECYCLE_INTERFACE: &str = "microcrab:agent/lifecycle@0.11.2";
pub const EXECUTE_MODE: &str = "execute";
pub const WIT_SOURCE: &str = include_str!("../wit/agent.wit");
pub const FRAMED_WIT_SOURCE: &str = include_str!("../framed/agent.wit");
pub const LIFECYCLE_WIT_SOURCE: &str = include_str!("../lifecycle/agent.wit");
pub const HOST_WIT_SOURCE: &str = include_str!("../host/host.wit");
pub const SESSION_WIT_SOURCE: &str = include_str!("../session/session.wit");

const STAGED_SUBDIR: &str = "wit-agent-0.11.1";

/// Stage an owned world WIT source alongside all canonical MicroCrab WIT dependencies into `out_dir`.
///
/// Writes files only when their content changes so incremental build timestamps remain stable.
pub fn stage_world(world_wit_source: &str, out_dir: &Path) -> io::Result<PathBuf> {
    let staged = out_dir.join(STAGED_SUBDIR);
    write_if_changed(&staged.join("world.wit"), world_wit_source.as_bytes())?;
    write_if_changed(&staged.join("deps/agent/agent.wit"), WIT_SOURCE.as_bytes())?;
    write_if_changed(
        &staged.join("deps/agent-framed/agent.wit"),
        FRAMED_WIT_SOURCE.as_bytes(),
    )?;
    write_if_changed(
        &staged.join("deps/host/host.wit"),
        HOST_WIT_SOURCE.as_bytes(),
    )?;
    write_if_changed(
        &staged.join("deps/session-api/session.wit"),
        SESSION_WIT_SOURCE.as_bytes(),
    )?;
    Ok(staged)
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
            fs::read_to_string(staged.join("deps/agent/agent.wit")).unwrap(),
            WIT_SOURCE
        );
        assert_eq!(
            fs::read_to_string(staged.join("deps/agent-framed/agent.wit")).unwrap(),
            FRAMED_WIT_SOURCE
        );
        assert_eq!(
            fs::read_to_string(staged.join("deps/host/host.wit")).unwrap(),
            HOST_WIT_SOURCE
        );
        assert_eq!(
            fs::read_to_string(staged.join("deps/session-api/session.wit")).unwrap(),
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
}
