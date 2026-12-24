//! Workspace task entry; child commands inherit the supported Rust toolchain.
#![forbid(unsafe_code)]
mod artifact_kind;
mod build_auxiliary;
mod build_wasm;
mod check_sans_fs;
mod check_session;
mod compose;
mod release_plan;
mod workspace;
use std::{error::Error, process::ExitCode};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("xtask: {error}");
            ExitCode::FAILURE
        }
    }
}
fn run() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("build-wasm") => build_wasm::run(args),
        Some("package-agent") => build_wasm::package_agent(args),
        Some("build-auxiliary") => build_auxiliary::run(args),
        Some("check-session") => check_session::run(args),
        Some("release-plan") => release_plan::run(args),
        Some("--help" | "-h") | None => {
            check_session::help();
            println!();
            build_wasm::help();
            println!();
            release_plan::help();
            println!("cargo xtask package-agent COMPONENT CATALOG_JSON OUTPUT");
            println!(
                "cargo xtask build-auxiliary <net-transport|process|fs-lister|mcp> OUTPUT_DIR"
            );
            Ok(())
        }
        Some(other) => Err(format!("unknown task {other:?}; use cargo xtask --help").into()),
    }
}
