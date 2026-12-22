//! Links the guest the way its CPU leaf says.
use std::env;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let var = |name| env::var(name).unwrap_or_default();
    if var("CARGO_CFG_TARGET_OS") == "none" && var("CARGO_CFG_TARGET_ARCH") == "aarch64" {
        let script = format!(
            "{}/../carrick-cpu-arm64/kernel.ld",
            var("CARGO_MANIFEST_DIR")
        );
        println!("cargo:rerun-if-changed={script}");
        println!("cargo:rustc-link-arg-bins=-T{script}");
    }
}
