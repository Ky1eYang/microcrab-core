use std::fs;
use std::io;
use std::path::PathBuf;

fn main() -> io::Result<()> {
    let manifest = PathBuf::from(
        std::env::var_os("CARGO_MANIFEST_DIR")
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "CARGO_MANIFEST_DIR"))?,
    );
    let out = PathBuf::from(
        std::env::var_os("OUT_DIR")
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "OUT_DIR"))?,
    );
    let staged = microcrab_agent_wit::stage_from_file(&manifest.join("wit/world.wit"), &out)?;
    let bindings = format!(
        "wit_bindgen::generate!({{ path: {staged:?}, world: \"net-transport\", generate_all }});\n"
    );
    let dst = out.join("aux-bindings.rs");
    if fs::read(&dst).ok().as_deref() != Some(bindings.as_bytes()) {
        fs::write(&dst, bindings)?;
    }
    Ok(())
}
