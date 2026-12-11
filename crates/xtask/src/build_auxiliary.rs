//! Build a standalone auxiliary Component for composition into an Agent.
use crate::build_wasm::{Staged, execute};
use std::{
    env,
    error::Error,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

struct AuxSpec {
    wasm_name: &'static str,
    mirrors: &'static [(&'static str, &'static str)],
}

fn aux_spec(name: &str) -> Result<AuxSpec, Box<dyn Error>> {
    match name {
        "net-transport" => Ok(AuxSpec {
            wasm_name: "microcrab_net_transport.wasm",
            mirrors: &[
                ("crates/agent/wit/host/host.wit", "wit/deps/host/host.wit"),
                (
                    "crates/agent/wit/session/session.wit",
                    "wit/deps/session/session.wit",
                ),
            ],
        }),
        "process" => Ok(AuxSpec {
            wasm_name: "microcrab_process.wasm",
            mirrors: &[("crates/agent/wit/host/host.wit", "wit/deps/host/host.wit")],
        }),
        "fs-lister" => Ok(AuxSpec {
            wasm_name: "microcrab_fs_lister.wasm",
            mirrors: &[("crates/agent/wit/host/host.wit", "wit/deps/host/host.wit")],
        }),
        "mcp" => Ok(AuxSpec {
            wasm_name: "microcrab_mcp.wasm",
            mirrors: &[
                ("crates/agent/wit/host/host.wit", "wit/deps/host/host.wit"),
                (
                    "crates/agent/wit/session/session.wit",
                    "wit/deps/session/session.wit",
                ),
            ],
        }),
        _ => Err(format!("unknown Agent auxiliary {name:?}").into()),
    }
}

/// Both build-wasm and standalone auxiliary builds use this persistent lock file.
/// Keeping the directory entry ensures queued and new callers lock the same file.
pub(crate) fn lock_output(output: &Path) -> Result<fs::File, Box<dyn Error>> {
    fs::create_dir_all(output)?;
    let path = output.join(".wasm-build.lock");
    let lock = fs::File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&path)
        .map_err(|error| format!("open {}: {error}", path.display()))?;
    lock.lock()
        .map_err(|error| format!("lock {}: {error}", path.display()))?;
    Ok(lock)
}

/// Caller holds the lock for `output` until it has consumed the artifact.
pub(crate) fn build_to(name: &str, output: &Path) -> Result<PathBuf, Box<dyn Error>> {
    let spec = aux_spec(name)?;
    let root = crate::workspace::root()?;
    let source = root.join("crates/agent/auxiliary").join(name);
    for (canonical, mirror) in spec.mirrors {
        if fs::read(root.join(canonical))? != fs::read(source.join(mirror))? {
            return Err(format!("Agent auxiliary mirror {mirror} differs from {canonical}").into());
        }
    }
    let target = output.join("target").join(name);
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    execute(
        Command::new(cargo)
            .current_dir(&source)
            .args([
                "build",
                "--locked",
                "--offline",
                "--release",
                "--target",
                "wasm32-unknown-unknown",
            ])
            .arg("--target-dir")
            .arg(&target),
        "Agent auxiliary Cargo build",
    )?;
    let module = target
        .join("wasm32-unknown-unknown/release")
        .join(spec.wasm_name);
    let destination = output.join(format!("{name}.component.wasm"));
    let staged = Staged::new(&destination)?;
    execute(
        Command::new("wasm-tools")
            .args(["component", "new"])
            .arg(module)
            .arg("-o")
            .arg(&staged.path),
        "Agent auxiliary conversion",
    )?;
    execute(
        Command::new("wasm-tools")
            .args(["validate", "--features", "all"])
            .arg(&staged.path),
        "Agent auxiliary validation",
    )?;
    execute(
        Command::new("wasm-tools")
            .args(["component", "targets"])
            .arg(source.join("wit"))
            .args(["--world", name])
            .arg(&staged.path),
        "Agent auxiliary WIT conformance",
    )?;
    staged.publish(&destination)?;
    Ok(destination)
}

pub(crate) fn run(mut args: impl Iterator<Item = String>) -> Result<(), Box<dyn Error>> {
    let name = args.next().ok_or(
        "build-auxiliary requires <net-transport|process|fs-lister|mcp> and an output directory",
    )?;
    let _ = aux_spec(&name)?;
    let output = args
        .next()
        .ok_or("build-auxiliary requires an output directory")?;
    if output.is_empty() || args.next().is_some() {
        return Err(
            "usage: cargo xtask build-auxiliary <net-transport|process|fs-lister|mcp> OUTPUT_DIR"
                .into(),
        );
    }
    let output = env::current_dir()?.join(output);
    let _lock = lock_output(&output)?;
    let destination = build_to(&name, &output)?;
    println!("auxiliary component: {}", destination.display());
    Ok(())
}
