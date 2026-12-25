//! Links a kernel file the way its CPU leaf says. A package in `crates` whose program is one has
//! `build = "../../build/kernel-file.rs"`, or calls it from a script of its own.
use std::env;

pub fn main() {
    println!("cargo:rerun-if-changed=../../build/kernel-file.rs");
    let var = |name| env::var(name).unwrap_or_default();
    let leaf = match var("CARGO_CFG_TARGET_ARCH").as_str() {
        "aarch64" => "carrick-cpu-arm64",
        "x86_64" => "carrick-cpu-x86",
        _ => return,
    };
    if var("CARGO_CFG_TARGET_OS") == "none" {
        let script = format!("{}/../{leaf}/kernel.ld", var("CARGO_MANIFEST_DIR"));
        println!("cargo:rerun-if-changed={script}");
        println!("cargo:rustc-link-arg-bins=-T{script}");
        // It runs at the one place that its script says.
        println!("cargo:rustc-link-arg-bins=--no-pie");
    }
}
