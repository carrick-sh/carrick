//! Links a kernel file the way its CPU leaf says. A package in `crates` whose program is one has
//! `build = "../../build/kernel-file.rs"`, or calls it from a script of its own. A package elsewhere has a copy. All that it needs
//! is the CPU's crate among its own dependencies.
use std::{env, fs, path::Path};

const NO_TABLES: &str = "SECTIONS { /DISCARD/ : { *(.eh_frame .eh_frame.*) } }\n";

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
    println!("cargo:rerun-if-env-changed=CARRICK_KERNEL_WITH_NAMES");
    // Nobody may tell Cargo that the planted mistake matters here. There are thousands of them, and each would build its kernel anew.
    if wrong("EachMistakeBuildsItsKernel") {
        println!("cargo:rerun-if-env-changed=CARRICK_PLANTED");
    }
    if env::var_os("CARRICK_KERNEL_WITH_NAMES").is_none() {
        without_tables(&var("OUT_DIR"));
    }
    println!("cargo:rustc-link-arg-bins=-T{script}");
    // It runs at the one place that its script says.
    println!("cargo:rustc-link-arg-bins=--no-pie");
}
/// How to follow a stack is only for tools on the host. Every kernel is compiled with that, and only a file with names keeps it: see
/// `.cargo/config.toml`. The first script that has a place for a section gets it, so this one comes before the CPU's.
fn without_tables(out: &str) {
    let script = Path::new(out).join("no-tables.ld");
    if let Err(why) = fs::write(&script, NO_TABLES) {
        println!("cargo::error={}: {why}", script.display());
    }
    println!("cargo:rustc-link-arg-bins=-T{}", script.display());
}
