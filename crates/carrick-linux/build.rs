//! Builds the kernel that `linux()` gives, for the CPU of whoever builds this crate. It takes Cargo about five seconds.
//!
//! This runs in the build of somebody else, and nothing of that build may get into the kernel: neither their flags nor
//! their profile. It has a target folder of its own, because Cargo waits as long as another Cargo has the same one.
use std::{
    collections::BTreeSet,
    env, fs, iter,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

const KERNEL: &str = "carrick-kernel-linux";

fn main() -> ExitCode {
    // No machine can start under Miri, so there is no `linux()` either.
    if env::var_os("CARGO_CFG_MIRI").is_some() {
        println!("cargo::rerun-if-changed=build.rs");
        return ExitCode::SUCCESS;
    }
    let Err(why) = build() else {
        return ExitCode::SUCCESS;
    };
    for line in why.lines() {
        println!("cargo::error={line}");
    }
    ExitCode::FAILURE
}

fn build() -> Result<(), String> {
    let cpu = var("CARGO_CFG_TARGET_ARCH")?;
    // The flags are those of `.cargo/config.toml`, where Arm's reason stands.
    let (target, flags) = match &*cpu {
        "x86_64" => ("x86_64-unknown-none", &[][..]),
        "aarch64" => (
            "aarch64-unknown-none-softfloat",
            &["-C", "target-feature=+lse"][..],
        ),
        _ => return Err(format!("Carrick has no kernel for {cpu}")),
    };
    // A planted test needs a planted kernel.
    let planted = env::var_os("CARGO_CFG_CARRICK_PLANTED").map(|_| ["--cfg", "carrick_planted"]);
    let flags = planted
        .iter()
        .flatten()
        .copied()
        .chain(flags.iter().copied());
    let flags: Vec<_> = flags.collect();
    // The ladder's `embedder` has to notice these. A build script can't use `wrong!`.
    let mistake = env::var("CARRICK_PLANTED").unwrap_or_default();
    let wrong = |name| planted.is_some() && mistake == name;

    let has = Command::new(var("RUSTC")?)
        .args(["--print", "target-libdir", "--target", target])
        .output()
        .map_err(|why| format!("Can't ask the Rust compiler: {why}"))?;
    let has = PathBuf::from(String::from_utf8_lossy(&has.stdout).trim());
    if !has.is_dir() && !wrong("carrick_ladder::NobodySaysWhatIsMissing") {
        return Err(format!(
            "Carrick brings its own kernel, and this Rust can't build it yet. Run: rustup target add {target}"
        ));
    }

    let out = PathBuf::from(var("OUT_DIR")?);
    let folder = out.join("build");
    let ours = Path::new(&var("CARGO_MANIFEST_DIR")?).join("../..");
    let mut cargo = Command::new(var("CARGO")?);
    if !wrong("carrick_ladder::TheirFlagsGetIn") {
        for (name, _) in env::vars_os() {
            if name.to_str().is_some_and(is_theirs) {
                cargo.env_remove(name);
            }
        }
        // Even if there is none, or a file in somebody's home could add its own.
        cargo.env("CARGO_ENCODED_RUSTFLAGS", flags.join("\u{1f}"));
    }
    let built = cargo
        .current_dir(&ours)
        .args(["build", "--locked", "--release", "--target", target])
        .args(["--package", KERNEL, "--bin", KERNEL, "--target-dir"])
        .arg(&folder)
        .output()
        .map_err(|why| format!("Can't start Cargo for the kernel: {why}"))?;
    if !built.status.success() {
        let said = String::from_utf8_lossy(&built.stderr);
        return Err(format!("Building the kernel failed.\n{said}"));
    }
    let file = folder.join(target).join("release").join(KERNEL);
    let copied = fs::copy(&file, out.join(KERNEL));
    copied.map_err(|why| format!("No kernel at {}: {why}", file.display()))?;

    // It's built again when any file changes that was read for it.
    let read = file.with_extension("d");
    let read = fs::read_to_string(&read).map_err(|why| format!("{}: {why}", read.display()))?;
    let sources = sources(&read);
    let manifests = sources.iter().filter_map(|file| {
        let mut all = file.ancestors().map(|dir| dir.join("Cargo.toml"));
        all.find(|file| file.is_file())
    });
    let manifests: BTreeSet<_> = manifests.collect();
    let shared = ["Cargo.toml", "Cargo.lock"].map(|name| ours.join(name));
    let own = Path::new("build.rs");
    for file in
        iter::once(own).chain((sources.iter().chain(&manifests).chain(&shared)).map(|it| &**it))
    {
        println!("cargo::rerun-if-changed={}", file.display());
    }
    Ok(())
}

fn var(name: &str) -> Result<String, String> {
    env::var(name).map_err(|why| format!("Cargo doesn't say {name}: {why}"))
}

/// What says how the other build goes. Its wrapper may be Clippy or Miri, and neither makes a kernel.
fn is_theirs(name: &str) -> bool {
    let whole = ["RUSTFLAGS", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"];
    let begins = ["CARGO_BUILD_", "CARGO_PROFILE_", "CARGO_TARGET_"];
    whole.contains(&name) || begins.iter().any(|it| name.starts_with(it))
}

/// The files after the colon. A space that belongs to a name has a backslash.
fn sources(read: &str) -> Vec<PathBuf> {
    let (_, files) = read.trim_end().split_once(": ").unwrap_or_default();
    let files = files.replace("\\ ", "\0");
    let files = files.split(' ').filter(|it| !it.is_empty());
    files.map(|it| it.replace('\0', " ").into()).collect()
}
