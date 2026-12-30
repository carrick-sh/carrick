//! Somebody else's kernel file, in a folder of their own, with our crates in it. They have our build script and nothing else that
//! says where our files are.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick::{Machine, System};
use carrick_bare::HangLimit;
#[cfg(carrick_planted)]
use carrick_ladder::mistakes;
use carrick_ladder::{
    native::compare_run,
    programs::named,
    run::{ANSWERS, launch, on_carrick, on_linux, watched},
};
use carrick_linux::Features;
use carrick_wire::wrong;
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::Duration,
};

/// Far longer than either takes.
const LIMIT: HangLimit = HangLimit::secs(120);
const X86: bool = cfg!(target_arch = "x86_64");
const TARGET: &str = if X86 {
    "x86_64-unknown-none"
} else {
    "aarch64-unknown-none-softfloat"
};
const LEAF: &str = if X86 {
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
const OF_LINUX: [&str; 2] = ["carrick-guest-linux", "carrick-kernel"];
/// The same for one that has only our small personality.
const OF_TOY: [&str; 2] = ["carrick-toy", "carrick-kernel"];

fn ours() -> PathBuf {
    let ours = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    ours.canonicalize().expect("our folder")
}
/// Where all of them are, with one folder for what cargo builds.
fn all() -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join("elsewhere")
}
/// Builds their kernel file, which is only a package with these crates of ours. Its source is that of our own.
fn build(name: &str, crates: &[&str]) -> (PathBuf, Output) {
    build_with(name, crates, |source| source)
}
/// The same, but they have changed our source.
fn build_with(name: &str, crates: &[&str], change: fn(String) -> String) -> (PathBuf, Output) {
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

/// It's linked as the CPU's crate says, wherever it lies itself. And then it runs a program.
#[test]
fn a_kernel_file_from_elsewhere() {
    let crates = [&OF_LINUX[..], &[LEAF]].concat();
    let (file, built) = build("their-kernel", &crates);
    let said = String::from_utf8_lossy(&built.stderr);
    assert!(
        built.status.success(),
        "no kernel file from elsewhere: {said}"
    );
    let kernel = fs::read(file).expect("a kernel");
    carrick_bare::alone(LIMIT, move || {
        let machine = Machine::builder(System::from_kernel_file(kernel)).memory(64 << 20);
        let machine = watched(machine.start(LIMIT.time() / 2).expect("a machine"));
        let hello = named("hello");
        let did = on_carrick(&machine, Features::default(), hello).expect("it runs");
        let record = on_linux(hello);
        compare_run(&record, &record.kernel, &did).expect("as on Linux");
        machine
            .shutdown(Duration::ZERO, ANSWERS.time())
            .expect("every CPU halts")
    })
}

/// The core stands by itself: with no other personality than our small one, there is a kernel file, and it runs a program. Nothing that
/// goes into it is a crate of Linux's. Whoever writes a personality has to do no more than this.
#[test]
fn a_kernel_file_without_linux() {
    let name = "their-kernel-without-linux";
    let mut crates = [&OF_TOY[..], &[LEAF]].concat();
    if wrong!(TheToyBringsLinux) {
        crates.push("carrick-linux-abi")
    }
    let (file, built) = build_with(name, &crates, |source| {
        source
            .replace("carrick_guest_linux::Linux", "carrick_toy::Toy")
            .replace("kernel!(Linux)", "kernel!(Toy)")
    });
    let said = String::from_utf8_lossy(&built.stderr);
    assert!(
        built.status.success(),
        "no kernel file without Linux: {said}"
    );
    let has = Command::new(env!("CARGO"))
        .current_dir(all().join(name))
        .args(["tree", "--offline", "--prefix=none", "--edges=normal,build"])
        .args(["--format={lib}", "--target", TARGET])
        .output()
        .expect("run cargo tree");
    let said = String::from_utf8_lossy(&has.stderr);
    assert!(has.status.success(), "{said}");
    let has = String::from_utf8_lossy(&has.stdout);
    assert!(has.contains("carrick_toy"), "what it is built from: {has}");
    let linuxs: Vec<_> = has.lines().filter(|it| it.contains("linux")).collect();
    assert_eq!(linuxs, [""; 0], "crates of Linux's in a kernel without it");

    let kernel = fs::read(file).expect("a kernel");
    carrick_bare::alone(LIMIT, move || {
        let machine = Machine::builder(System::from_kernel_file(kernel)).memory(64 << 20);
        let machine = watched(machine.start(LIMIT.time() / 2).expect("a machine"));
        let running = machine.run(launch(named("toy_hello"), &[]));
        let output = running.expect("a launch").wait_with_output();
        let output = output.expect("it ends");
        assert_eq!(output.stdout.bytes, b"hello from toy\n", "what it prints");
        machine
            .shutdown(Duration::ZERO, ANSWERS.time())
            .expect("every CPU halts")
    })
}

/// A kernel has all of its mistakes in it, and hears which one is planted only when it runs. So whoever plants the next one gets the
/// kernel that is there. This always asks for a planted kernel, or only `scripts/mistakes.sh` could see it.
#[test]
fn all_mistakes_share_a_kernel() {
    let planted = env::var("CARRICK_PLANTED").unwrap_or_default();
    // The script hears of a mistake of its own only when it runs. So a mistake has a folder of its own, and begins with an empty one.
    let own = planted.rsplit("::").next().unwrap_or_default();
    let target = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("shared")
        .join(format!("kernel{own}"));
    if !own.is_empty() && target.exists() {
        fs::remove_dir_all(&target).expect("an empty folder");
    }
    let mut flags = "--cfg carrick_planted".to_owned();
    if !X86 {
        flags += " -C target-feature=+lse"
    }
    let asks = |mistake: &str| {
        let built = Command::new(env!("CARGO"))
            .current_dir(ours())
            .args(["build", "--locked", "--profile", "checked"])
            .args(["--target", TARGET, "--package", "carrick-bare"])
            .args(["--bin", "peer", "--target-dir"])
            .arg(&target)
            .env("RUSTFLAGS", &flags)
            .env("RUSTC_WORKSPACE_WRAPPER", "")
            .env("CARGO_TERM_COLOR", "never")
            .env("CARRICK_PLANTED", mistake)
            .output();
        let built = built.expect("run cargo");
        let said = String::from_utf8_lossy(&built.stderr).into_owned();
        assert!(built.status.success(), "no planted kernel: {said}");
        said
    };
    asks(&planted);
    let said = asks("another");
    assert!(
        !said.contains("Compiling"),
        "with another mistake it builds the kernel again: {said}"
    );
}

/// They have forgotten the CPU's crate. Without a word from us the linker would put the kernel anywhere.
#[test]
fn a_kernel_file_without_its_cpu() {
    let (_, built) = build("their-kernel-without-a-cpu", &OF_LINUX);
    let said = String::from_utf8_lossy(&built.stderr);
    let says = format!("A kernel file needs {LEAF} among its own dependencies");
    assert!(said.contains(&says), "nobody says what is missing: {said}");
    assert!(!built.status.success(), "the build goes on")
}
