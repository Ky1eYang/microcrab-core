//! Stage canonical MicroCrab agent WIT dependencies and emit guest bindings.
use std::fs;
use std::io;
use std::path::PathBuf;

fn build_guest_world_wit() -> String {
    let mut wit = String::from(
        "package microcrab:sdk-guest@0.1.0;\n\nworld guest {\n  include microcrab:agent/essential@0.13.3;\n  include microcrab:agent/creation@0.13.3;\n",
    );
    if cfg!(feature = "tools") {
        wit.push_str("  include microcrab:agent/tools@0.13.3;\n");
    }
    if cfg!(feature = "round-hooks") {
        wit.push_str("  export microcrab:agent/round@0.13.3;\n");
    }
    if cfg!(feature = "collaboration-hooks") {
        wit.push_str("  export microcrab:agent/collaboration@0.13.3;\n");
    }
    if cfg!(feature = "slash-commands") {
        wit.push_str("  export microcrab:agent/slash@0.13.3;\n");
    }
    wit.push_str("}\n");
    wit
}

fn main() -> io::Result<()> {
    let out_dir = PathBuf::from(
        std::env::var_os("OUT_DIR")
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "OUT_DIR"))?,
    );
    let wit = build_guest_world_wit();
    let staged = microcrab_agent_wit::stage_world(&wit, &out_dir)?;
    let bindings = format!(
        "wit_bindgen::generate!({{ path: {staged:?}, world: \"guest\", generate_all, pub_export_macro: true, export_macro_name: \"__export_sdk_guest\", default_bindings_module: \"microcrab_agent_sdk::bindings\" }});\n"
    );
    let dst = out_dir.join("sdk-bindings.rs");
    if fs::read(&dst).ok().as_deref() != Some(bindings.as_bytes()) {
        fs::write(&dst, bindings)?;
    }
    Ok(())
}
