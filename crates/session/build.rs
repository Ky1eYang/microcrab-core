#[path = "../agent/wit/build_support.rs"]
mod wit_support;

fn main() -> std::io::Result<()> {
    println!("cargo:rerun-if-changed=../agent/wit/build_support.rs");
    let manifest =
        std::path::PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, "CARGO_MANIFEST_DIR")
        })?);
    let staged = wit_support::stage(&manifest, "runtime.wit", true)?;
    let out = std::path::PathBuf::from(
        std::env::var_os("OUT_DIR")
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "OUT_DIR"))?,
    );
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
             }});\n",
            staged
        ),
    )?;
    Ok(())
}
