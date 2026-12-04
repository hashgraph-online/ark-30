//! Embed the lockfile distributed with this CLI or shared by its workspace.
use std::{env, fs, path::PathBuf};

fn main() {
    // Cargo includes a lockfile at the root of the published CLI archive.
    // A workspace build shares the lockfile at the repository root.
    let crate_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let packaged = crate_dir.join("Cargo.lock");
    let lockfile = if packaged.is_file() {
        packaged
    } else {
        crate_dir.join("../../Cargo.lock")
    };
    println!("cargo:rerun-if-changed={}", lockfile.display());
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::copy(lockfile, out.join("Cargo.lock"))
        .expect("embed the CLI package or workspace lockfile");
}
