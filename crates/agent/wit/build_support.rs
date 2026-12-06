//! Deterministic staging of owner-maintained WIT sources for build scripts.
//!
//! This module has no Cargo dependencies. Include it from a build script with
//! `#[path = "..."] mod wit_support;`; generated dependencies live only in OUT_DIR.
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Stage an owned world and its canonical WIT dependencies into OUT_DIR.
pub fn stage(manifest: &Path, world: &str, _runtime: bool) -> io::Result<PathBuf> {
    let root = manifest
        .ancestors()
        .find(|path| {
            path.join("crates/agent/wit/wit/agent.wit").is_file()
                && path.join("crates/host/wit/host.wit").is_file()
        })
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "canonical WIT source root"))?;
    let out = PathBuf::from(
        std::env::var_os("OUT_DIR")
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "OUT_DIR"))?,
    )
    // Keep the additive framed interfaces beside the unchanged Agent package.
    .join("wit-agent-0.11.1");
    copy(&manifest.join("wit").join(world), &out.join("world.wit"))?;
    copy(
        &root.join("crates/agent/wit/wit/agent.wit"),
        &out.join("deps/agent/agent.wit"),
    )?;
    copy(
        &root.join("crates/agent/wit/framed/agent.wit"),
        &out.join("deps/agent-framed/agent.wit"),
    )?;
    copy(
        &root.join("crates/host/wit/host.wit"),
        &out.join("deps/host/host.wit"),
    )?;
    copy(
        &root.join("crates/session/wit/session.wit"),
        &out.join("deps/session-api/session.wit"),
    )?;
    Ok(out)
}

fn copy(source: &Path, destination: &Path) -> io::Result<()> {
    println!("cargo:rerun-if-changed={}", source.display());
    let parent = destination
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "WIT destination parent"))?;
    fs::create_dir_all(parent)?;
    let content = fs::read(source)?;
    if fs::read(destination).ok().as_deref() != Some(content.as_slice()) {
        fs::write(destination, content)?;
    }
    Ok(())
}
