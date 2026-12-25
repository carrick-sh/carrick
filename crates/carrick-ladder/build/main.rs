//! Links a kernel file as its CPU leaf says, and gathers what each program and each call says about itself.
#[path = "../src/facts/gather.rs"]
mod gather;
#[path = "../../../build/kernel-file.rs"]
mod kernel_file;

/// Nobody plants a mistake in a build script. The tests plant them where the library has the same file.
macro_rules! wrong {
    ($name:ident) => {
        false
    };
}
use gather::{Kind, gather};
use std::{env, fs, path::PathBuf, process::ExitCode};
use wrong;

fn main() -> ExitCode {
    kernel_file::main();
    let var = |name| PathBuf::from(env::var_os(name).expect("Cargo says it"));
    let (ladder, out) = (var("CARGO_MANIFEST_DIR"), var("OUT_DIR"));
    println!("cargo:rerun-if-changed=build");
    println!("cargo:rerun-if-changed=src/facts/gather.rs");
    let mut wrong = Vec::new();
    for kind in Kind::ALL {
        println!("cargo:rerun-if-changed={}", kind.folder());
        match gather(&ladder, kind) {
            Ok(text) => fs::write(out.join(kind.output()), text).expect("our own folder"),
            Err(why) => wrong.push(why.to_string()),
        }
    }
    if wrong.is_empty() {
        return ExitCode::SUCCESS;
    }
    // Cargo shows these lines without what surrounds them otherwise.
    for line in wrong.iter().flat_map(|why| why.lines()) {
        println!("cargo::error={line}");
    }
    ExitCode::FAILURE
}
