use std::path::PathBuf;

fn main() -> std::io::Result<()> {
    let manifest =
        PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, "CARGO_MANIFEST_DIR")
        })?);
    let out = PathBuf::from(
        std::env::var_os("OUT_DIR")
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "OUT_DIR"))?,
    );
    let staged = microcrab_agent_wit::stage_from_file(&manifest.join("wit/world.wit"), &out)?;
    let root = manifest
        .ancestors()
        .find(|path| {
            path.join("crates/agent/auxiliary/process/wit/world.wit")
                .is_file()
        })
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "canonical process auxiliary WIT",
            )
        })?;
    let aux_wit_src = root.join("crates/agent/auxiliary/process/wit/world.wit");
    println!("cargo:rerun-if-changed={}", aux_wit_src.display());
    let aux_wit_dst = staged.join("deps/process/world.wit");
    if let Some(parent) = aux_wit_dst.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let aux_wit_bytes = std::fs::read(&aux_wit_src)?;
    if std::fs::read(&aux_wit_dst).ok().as_deref() != Some(aux_wit_bytes.as_slice()) {
        std::fs::write(&aux_wit_dst, aux_wit_bytes)?;
    }
    std::fs::write(
        out.join("guest-bindings.rs"),
        format!(
            "wit_bindgen::generate!({{ path: {:?}, world: \"universal\", generate_all }});\n",
            staged
        ),
    )?;
    Ok(())
}
