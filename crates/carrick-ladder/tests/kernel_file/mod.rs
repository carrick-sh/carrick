//! Somebody else's kernel file, in a folder of their own, with our crates in it. They have our build script and nothing else that
//! says where our files are.
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

pub const X86: bool = cfg!(target_arch = "x86_64");
pub const TARGET: &str = if X86 {
    "x86_64-unknown-none"
} else {
    "aarch64-unknown-none-softfloat"
};
pub const LEAF: &str = if X86 {
    "carrick-cpu-x86"
} else {
    "carrick-cpu-arm64"
};
const MANIFEST: &str = r#"edition = "2024"
[workspace]
[profile.release]
overflow-checks = true
[dependencies]
"#;
/// What a kernel file for Linux programs needs beside its CPU's crate.
pub const OF_LINUX: [&str; 2] = ["carrick-guest-linux", "carrick-kernel"];
/// The same for one that has only our small personality.
pub const OF_TOY: [&str; 2] = ["carrick-toy", "carrick-kernel"];

pub fn ours() -> PathBuf {
    let ours = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    ours.canonicalize().expect("our folder")
}
/// Where all of them are, with one folder for what cargo builds.
pub fn all() -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join("elsewhere")
}
/// Builds their kernel file, which is only a package with these crates of ours. Its source is that of our own.
pub fn build(name: &str, crates: &[&str]) -> (PathBuf, Output) {
    build_with(name, crates, |source| source)
}
/// The same, but they have changed our source.
pub fn build_with(name: &str, crates: &[&str], change: fn(String) -> String) -> (PathBuf, Output) {
    let ours = ours();
    let all = all();
    let dir = all.join(name);
    fs::create_dir_all(dir.join("src")).expect("a folder");
    let mut manifest = format!("[package]\nname = {name:?}\n{MANIFEST}");
    for one in crates {
        manifest += &format!("{one} = {{ path = {:?} }}\n", ours.join("crates").join(one));
    }
    fs::write(dir.join("Cargo.toml"), manifest).expect("their manifest");
    // Cargo doesn't know that another mistake is planted, so the script names it. With another one it's a new script.
    let planted = env::var("CARRICK_PLANTED").unwrap_or_default();
    let script = fs::read_to_string(ours.join("build/kernel-file.rs")).expect("our script");
    let script = format!("{script}// Planted: {planted:?}\n");
    fs::write(dir.join("build.rs"), script).expect("their copy of it");
    // With the versions that we have, nothing has to come from the internet.
    fs::copy(ours.join("Cargo.lock"), dir.join("Cargo.lock")).expect("our versions");
    for source in ["main.rs", "kernel.rs"] {
        let from = ours.join("crates/carrick-kernel-linux/src").join(source);
        let text = change(fs::read_to_string(from).expect("our source"));
        fs::write(dir.join("src").join(source), text).expect("theirs");
    }

    let mut flags = Vec::new();
    if !X86 {
        flags.push("-C target-feature=+lse")
    }
    if cfg!(carrick_planted) {
        flags.push("--cfg carrick_planted")
    }
    let built = Command::new(env!("CARGO"))
        .current_dir(&dir)
        .args(["build", "--release", "--offline", "--target", TARGET])
        .arg("--target-dir")
        .arg(all.join("target"))
        .env("RUSTFLAGS", flags.join(" "))
        .output();
    let file = all.join("target").join(TARGET).join("release").join(name);
    (file, built.expect("run cargo"))
}
/// Our source with the small personality in the place of Linux.
pub fn only_the_toy(source: String) -> String {
    source
        .replace("carrick_guest_linux::Linux", "carrick_toy::Toy")
        .replace("kernel!(Linux)", "kernel!(Toy)")
}
