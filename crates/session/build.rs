use std::path::PathBuf;

fn main() -> std::io::Result<()> {
    if std::env::var_os("CARGO_FEATURE_WASM").is_none() {
        return Ok(());
    }
    let manifest =
        PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, "CARGO_MANIFEST_DIR")
        })?);
    let out = PathBuf::from(
        std::env::var_os("OUT_DIR")
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "OUT_DIR"))?,
    );
    let staged = microcrab_agent_wit::stage_from_file(&manifest.join("wit/runtime.wit"), &out)?;
    println!("cargo:rustc-env=MICROCRAB_WIT_DIR={}", staged.display());
    std::fs::write(
        out.join("runtime-bindings.rs"),
        format!(
            "wasmtime::component::bindgen!({{\n\
                 path: {:?},\n\
                 world: \"runtime\",\n\
                 exports: {{ default: async | store }},\n\
                 imports: {{\n\
                     \"microcrab:host/process@0.2.0\": async | store,\n\
                     \"microcrab:host/fs-async@0.2.0\": async | store,\n\
                     \"microcrab:host/net@0.2.0\": async | store,\n\
                 }},\n\
                 require_store_data_send: true,\n\
             }});\n\
             mod creation {{\n\
                 wasmtime::component::bindgen!({{\n\
                     path: {:?}, world: \"creation\",\n\
                     exports: {{ default: async | store }},\n\
                     require_store_data_send: true,\n\
                 }});\n\
             }}\n",
            staged, staged
        ),
    )?;
    Ok(())
}
