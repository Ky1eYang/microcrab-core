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
    std::fs::write(
        out.join("guest-bindings.rs"),
        format!(
            "wit_bindgen::generate!({{ path: {:?}, world: \"universal\", generate_all }});\n",
            staged
        ),
    )?;
    Ok(())
}
