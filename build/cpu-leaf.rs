//! A CPU leaf says where its linker script is. Cargo hands that on to the build script of every package that depends on the leaf
//! itself, as `DEP_CARRICK_CPU_X86_SCRIPT` or `DEP_CARRICK_CPU_ARM64_SCRIPT`. So a kernel file may lie anywhere, in our
//! `crates` or in a repository of somebody else's.
use std::env;

fn main() {
    println!("cargo::rerun-if-changed=../../build/cpu-leaf.rs");
    let leaf = env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
    println!("cargo::metadata=script={leaf}/kernel.ld");
}
