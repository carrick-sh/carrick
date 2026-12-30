//! Builds the kernel that `linux()` gives, for the CPU of whoever builds this crate. It takes Cargo about five seconds.
//!
//! This runs in the build of somebody else, and nothing of that build may get into the kernel: not their flags, not their
//! profile, and nothing that a Cargo config file of theirs says. So whatever counts is said here again, where it counts most.
//! The other Cargo has folders of its own, because it waits as long as another one has the same, and it never asks the
//! internet for anything.
use std::{
    collections::BTreeSet,
    env, fs,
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
    // The flags are those of `.cargo/config.toml`, where the reasons stand.
    let (target, flags) = match &*cpu {
        "x86_64" => (
            "x86_64-unknown-none",
            &["-C", "force-unwind-tables=yes"][..],
        ),
        "aarch64" => (
            "aarch64-unknown-none-softfloat",
            &["-C", "target-feature=+lse", "-C", "force-unwind-tables=yes"][..],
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
    let wrong = |name| planted.is_some() && mistake.strip_prefix("carrick_ladder::") == Some(name);

    let has = Command::new(var("RUSTC")?)
        .args(["--print", "target-libdir", "--target", target])
        .output()
        .map_err(|why| format!("Can't ask the Rust compiler: {why}"))?;
    let has = PathBuf::from(String::from_utf8_lossy(&has.stdout).trim());
    if !has.is_dir() && !wrong("NobodySaysWhatIsMissing") {
        return Err(format!(
            "Carrick brings its own kernel, and this Rust can't build it yet. Run: rustup target add {target}"
        ));
    }

    let out = PathBuf::from(var("OUT_DIR")?);
    let folder = out.join("build");
    let ours = Path::new(&var("CARGO_MANIFEST_DIR")?).join("../..");
    // Cargo reads the config files of every folder above ours, and the one in somebody's home. One on the command line counts
    // more than those, and more than the variables.
    let mut config = format!("[target.{target}]\nlinker = \"rust-lld\"\n");
    if !wrong("TheKernelIsBuiltInTheirFolder") {
        // The second is only for the list of files below: they are said in full unless they are in there.
        let folder = if wrong("RustWritesTheFolder") {
            format!("{folder:?}")
        } else {
            quoted(&folder.to_string_lossy())
        };
        config += &format!("[build]\nbuild-dir = {folder}\ndep-info-basedir = {folder}\n");
    }
    if !wrong("TheirProfileGetsIn") {
        // The Finder of a Mac leaves a `.DS_Store` in each folder that somebody looks into.
        let is_crate = |it: &Path| it.join("Cargo.toml").is_file() || wrong("EveryNameIsACrate");
        config += &profile(&ours, is_crate)?;
    }
    let says = out.join("config.toml");
    fs::write(&says, config).map_err(|why| format!("{}: {why}", says.display()))?;

    let mut cargo = Command::new(var("CARGO")?);
    if !wrong("TheirFlagsGetIn") {
        // Only for these does a variable count more than the command line. Their wrapper may be Clippy, which makes no kernel.
        // Cargo puts the name of the last one into the hashes that are part of each symbol, even if it's empty.
        cargo
            .env("CARGO_ENCODED_RUSTFLAGS", flags.join("\u{1f}"))
            .env("CARGO_INCREMENTAL", "0")
            .env("RUSTC_WRAPPER", "")
            .env("RUSTC_WORKSPACE_WRAPPER", "");
    }
    // `build` first looks for every crate that our tests use too, and most people don't have those. `install` wants only what
    // the kernel is made of, and all of that is here. With `--locked` it would look for the others again, and our lock file has
    // nothing to say about the kernel.
    if wrong("TheKernelNeedsTheInternet") {
        cargo.args(["build", "--release", "--package", KERNEL]);
    } else {
        cargo.args(["install", "--no-track", "--force", "--path"]);
        cargo.arg(Path::new("crates").join(KERNEL));
        cargo.arg("--root").arg(&folder);
    }
    let built = cargo
        .current_dir(&ours)
        // With it, a stable Cargo would take `[unstable]` from their files.
        .env_remove("RUSTC_BOOTSTRAP")
        .args(["--offline", "--bin", KERNEL, "--target", target])
        .arg("--target-dir")
        .arg(&folder)
        .arg("--config")
        .arg(&says)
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
    println!("cargo::rerun-if-changed=build.rs");
    if wrong("NobodyWatchesTheKernelsFiles") {
        return Ok(());
    }
    let read = file.with_extension("d");
    let read = fs::read_to_string(&read).map_err(|why| format!("{}: {why}", read.display()))?;
    let sources = sources(&read);
    let manifests = sources.iter().filter_map(|file| {
        let mut all = file.ancestors().map(|dir| dir.join("Cargo.toml"));
        all.find(|file| file.is_file())
    });
    let manifests: BTreeSet<_> = manifests.collect();
    let shared = [ours.join("Cargo.toml")];
    for file in sources.iter().chain(&manifests).chain(&shared) {
        println!("cargo::rerun-if-changed={}", file.display());
    }
    Ok(())
}

fn var(name: &str) -> Result<String, String> {
    env::var(name).map_err(|why| format!("Cargo doesn't say {name}: {why}"))
}

/// The profile of the kernel, as our own manifest has it, for a config file. There it can also be said for a single crate, and
/// that counts more. So it's said for each of ours too.
fn profile(ours: &Path, is_crate: impl Fn(&Path) -> bool) -> Result<String, String> {
    let file = ours.join("Cargo.toml");
    let all = fs::read_to_string(&file).map_err(|why| format!("{}: {why}", file.display()))?;
    let (_, all) = all.split_once("\n[profile.release]\n").unwrap_or_default();
    let keys: Vec<_> = all
        .lines()
        .take_while(|line| line.contains(" = "))
        .collect();
    if keys.is_empty() {
        return Err(format!("No profile for the kernel in {}", file.display()));
    }
    // Cargo has these three only for all crates together.
    let whole = ["lto = ", "panic = ", "rpath = "];
    let each = keys
        .iter()
        .filter(|line| !whole.iter().any(|key| line.starts_with(key)));
    let each: Vec<_> = each.copied().collect();
    let mut says = format!("[profile.release]\n{}\n", keys.join("\n"));
    let crates = ours.join("crates");
    let crates = fs::read_dir(&crates).map_err(|why| format!("{}: {why}", crates.display()))?;
    for one in crates {
        let one = one.map_err(|why| format!("Can't read the names of our crates: {why}"))?;
        if !is_crate(&one.path()) {
            continue;
        }
        let name = quoted(&one.file_name().to_string_lossy());
        let each = each.join("\n");
        says += &format!("[profile.release.package.{name}]\n{each}\n");
    }
    Ok(says)
}

/// A string for a config file. Rust's own way to quote isn't TOML's: it writes an accent that follows its letter as `\u{301}`.
fn quoted(text: &str) -> String {
    let mut all = String::from("\"");
    for one in text.chars() {
        match one {
            '"' | '\\' => all.extend(['\\', one]),
            _ if one.is_ascii_control() => all += &format!("\\u{:04x}", u32::from(one)),
            _ => all.push(one),
        }
    }
    all + "\""
}

/// The files after the colon. A space that belongs to a name has a backslash.
fn sources(read: &str) -> Vec<PathBuf> {
    let (_, files) = read.trim_end().split_once(": ").unwrap_or_default();
    let files = files.replace("\\ ", "\0");
    let files = files.split(' ').filter(|it| !it.is_empty());
    files.map(|it| it.replace('\0', " ").into()).collect()
}
