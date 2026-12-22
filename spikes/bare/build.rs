//! Builds the bare guest for the host's instruction set as one flat image.
use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=guest");
    println!("cargo:rerun-if-changed=src/abi.rs");
    let target = match env::var("CARGO_CFG_TARGET_ARCH").unwrap().as_str() {
        "x86_64" => "x86_64-unknown-none",
        "aarch64" => "aarch64-unknown-none-softfloat",
        other => panic!("no guest for {other}"),
    };
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let status = Command::new(env::var("RUSTC").unwrap())
        .args(["--edition=2024", "--crate-name=guest", "--crate-type=bin"])
        .args(["--target", target, "-Copt-level=2", "-Cpanic=abort"])
        .args(["-Crelocation-model=static", "-Ccode-model=small"])
        .args(["-Clink-arg=-Tguest/link.ld", "-Clink-arg=--oformat=binary"])
        .arg(format!("-Clink-arg=-Map={}", out.join("guest.map").display()))
        .arg("-o")
        .arg(out.join("guest.bin"))
        .arg("guest/main.rs")
        .status()
        .expect("run rustc for the guest");
    assert!(status.success(), "guest build failed");
}
