//! Stabilize compiler location strings and target crate IDs for the private build.
use std::{
    env,
    process::{Command, ExitCode},
};

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let mut compiler = Command::new(args.next().expect("Cargo supplies a compiler path"));
    let mut args: Vec<_> = args.collect();
    if let (Ok(dir), Ok(name), Ok(version)) = (
        env::var("CARGO_MANIFEST_DIR"),
        env::var("CARGO_PKG_NAME"),
        env::var("CARGO_PKG_VERSION"),
    ) {
        let canonical = format!("/crates/{name}-{version}");
        // Cargo fingerprints path dependencies outside this standalone workspace
        // by absolute directory. Those IDs influence symbol and function order
        // even after stripping. Use a stable codegen ID for each package in
        // this exact, locked, single-feature Wasm graph. Cargo still handles
        // fingerprinting, cache invalidation and output filenames.
        if args.iter().any(|arg| arg == "wasm32-unknown-unknown") {
            for index in 1..args.len() {
                if args[index - 1] == "-C"
                    && args[index].as_encoded_bytes().starts_with(b"metadata=")
                {
                    args[index] = format!("metadata=ark30-portable-{name}-{version}").into();
                }
            }
        }
        compiler.arg(format!("--remap-path-prefix={dir}={canonical}"));
        if let Ok(out) = env::var("OUT_DIR") {
            compiler.arg(format!("--remap-path-prefix={out}={canonical}/generated"));
        }
    }
    match compiler.args(args).status() {
        Ok(status) if status.success() => ExitCode::SUCCESS,
        Ok(status) => ExitCode::from(status.code().unwrap_or(1) as u8),
        Err(e) => {
            eprintln!("Could not invoke rustc: {e}");
            ExitCode::FAILURE
        }
    }
}
