//! Links a kernel file the way its CPU leaf says. A package in `crates` whose program is one has
//! `build = "../../build/kernel-file.rs"`, or calls it from a script of its own. A package elsewhere has a copy. All that it needs
//! is the CPU's crate among its own dependencies.
use std::env;

pub fn main() {
    println!("cargo:rerun-if-changed=../../build/kernel-file.rs");
    let var = |name: &str| env::var(name).unwrap_or_default();
    let (leaf, told) = match var("CARGO_CFG_TARGET_ARCH").as_str() {
        "aarch64" => ("carrick-cpu-arm64", "DEP_CARRICK_CPU_ARM64_SCRIPT"),
        "x86_64" => ("carrick-cpu-x86", "DEP_CARRICK_CPU_X86_SCRIPT"),
        _ => return,
    };
    if var("CARGO_CFG_TARGET_OS") != "none" {
        return;
    }
    // The ladder's `elsewhere` has to notice these. A build script can't use `wrong!`.
    let planted = env::var_os("CARGO_CFG_CARRICK_PLANTED").is_some();
    let mistake = var("CARRICK_PLANTED");
    let wrong = |name| planted && mistake.strip_prefix("carrick_ladder::") == Some(name);

    // `build/cpu-leaf.rs` has said it, and Cargo gives it to us.
    let mut script = var(told);
    if wrong("AKernelFileLiesBesideItsLeaf") {
        script = format!("{}/../{leaf}/kernel.ld", var("CARGO_MANIFEST_DIR"));
    }
    if script.is_empty() && !wrong("NobodySaysThatACpuIsMissing") {
        println!(
            "cargo::error=A kernel file needs {leaf} among its own dependencies, which says how to link it"
        );
        return;
    }
    println!("cargo:rerun-if-changed={script}");
    println!("cargo:rustc-link-arg-bins=-T{script}");
    // It runs at the one place that its script says.
    println!("cargo:rustc-link-arg-bins=--no-pie");
}
