//! A measurement for #5745, and nothing to land.
#![cfg(all(target_os = "linux", target_arch = "aarch64"))]
#[test]
fn measure() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let end = std::process::Command::new("sh")
        .args(["scripts/measure-5745.sh"])
        .current_dir(root)
        .status();
    println!("{end:?}")
}
