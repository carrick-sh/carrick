//! Somebody else's program that runs Linux programs on carrick. It has nothing but our two crates.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick_bare::build_kernel_as;
use carrick_ladder::{
    plant::uses_vm,
    programs::{TargetArch, committed_bytes, named},
};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    env,
    ffi::OsString,
    fs::{self, File, Permissions},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::{LazyLock, Mutex, MutexGuard, PoisonError},
};

const THEIRS: &str = r#"
use carrick::{LaunchSpec, Machine, Stdio};
use carrick_linux::{Container, Image, linux};
use std::{env, error::Error, io::Write, time::Duration};

fn main() -> Result<(), Box<dyn Error>> {
    let machine = Machine::new(linux(), Duration::from_secs(30))?;
    let image = Image::pack(env::args().nth(1).ok_or("which folder?")?)?;
    let hello = Container::new(image).command(["/hello"]);
    let running = machine.run(LaunchSpec {
        stdout: Stdio::Captured { most: 1 << 20 },
        ..hello.launch()?
    })?;
    std::io::stdout().write_all(&running.wait_with_output()?.stdout.bytes)?;
    Ok(())
}
"#;
/// It isn't optimised by itself, and then our own CPU is slow.
const MANIFEST: &str = r#"
[package]
name = "theirs"
edition = "2024"
[workspace]
[dependencies]
carrick = { path = "../ours/crates/carrick" }
carrick-linux = { path = "../ours/crates/carrick-linux" }
[profile.dev]
opt-level = 3
"#;
/// Cargo reads it for every crate below its folder, and ours is there too. Each line would give us another kernel, or none.
const CONFIG: &str = r#"
[build]
build-dir = "their builds"
rustc-wrapper = "OURS/crates/carrick-ladder/tests/embedder/wrapper"
incremental = true
[profile.release]
opt-level = 1
debug = true
split-debuginfo = "unpacked"
strip = "symbols"
debug-assertions = true
overflow-checks = false
lto = "fat"
panic = "abort"
incremental = true
codegen-units = 1
rpath = true
[profile.release.package.carrick-kernel]
overflow-checks = false
[target.KERNEL]
linker = "false"
rustflags = ["-C", "overflow-checks=off"]
[patch.crates-io]
nobodys = { path = "nobodys" }
"#;
const KERNEL: &str = if cfg!(target_arch = "x86_64") {
    "x86_64-unknown-none"
} else {
    "aarch64-unknown-none-softfloat"
};

/// Their folder. Ours is in it, as a git submodule would be, and their crate beside that.
struct Folder {
    dir: PathBuf,
    /// What our build script made when they built it first.
    script: PathBuf,
    out: PathBuf,
    kernel: Vec<u8>,
    /// Another process waits until this one has ended.
    _turn: File,
}
/// One test at a time has it.
fn theirs() -> MutexGuard<'static, Folder> {
    static ONE: LazyLock<Mutex<Folder>> = LazyLock::new(|| Mutex::new(Folder::new()));
    ONE.lock().unwrap_or_else(PoisonError::into_inner)
}
impl Folder {
    fn new() -> Folder {
        let ours = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let ours = ours.canonicalize().expect("our folder");
        // A name may have a space, quotes, and an accent that follows its letter, as old disks of a Mac write it.
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("somebody else's \"cafe\u{301}\"");
        for made in ["theirs/src", "nobodys/src", ".cargo"] {
            fs::create_dir_all(dir.join(made)).expect("a folder");
        }
        let turn = File::create(dir.join("lock")).and_then(|file| file.lock().map(|()| file));
        let turn = turn.expect("a turn");

        for part in [
            ".cargo",
            "build",
            "crates",
            "third_party",
            "Cargo.toml",
            "Cargo.lock",
        ] {
            mirror(&ours.join(part), &dir.join("ours").join(part));
        }
        write(&dir.join("theirs/Cargo.toml"), MANIFEST.as_bytes());
        write(&dir.join("theirs/src/main.rs"), THEIRS.as_bytes());
        // With the versions that we have, nothing has to come from the internet.
        mirror(&ours.join("Cargo.lock"), &dir.join("theirs/Cargo.lock"));
        let nobodys = b"[package]\nname = \"nobodys\"\nversion = \"1.0.0\"\n";
        write(&dir.join("nobodys/Cargo.toml"), nobodys);
        write(&dir.join("nobodys/src/lib.rs"), b"");
        let config = CONFIG.replace("KERNEL", KERNEL);
        let config = config.replace("OURS", ours.to_str().expect("UTF-8"));
        write(&dir.join(".cargo/config.toml"), config.as_bytes());
        // Whatever an earlier mistake has left there.
        let _ = fs::remove_dir_all(dir.join("their builds").join(KERNEL));
        // Cargo doesn't know that another mistake is planted, so it hears that the build script is new.
        let planted = env::var("CARRICK_PLANTED").unwrap_or_default();
        let last = dir.join("planted");
        if fs::read(&last).ok().as_deref() != Some(planted.as_bytes()) {
            let script = dir.join("ours/crates/carrick-linux/build.rs");
            let same = fs::read(&script).expect("our build script");
            fs::write(&script, same).expect("the same again");
            fs::write(&last, planted).expect("which mistake it was");
        }

        let mut folder = Folder {
            dir,
            script: PathBuf::new(),
            out: PathBuf::new(),
            kernel: Vec::new(),
            _turn: turn,
        };
        let (script, out) = folder.build();
        folder.script = script;
        folder.out = out;
        folder.kernel = folder.kernel();
        folder
    }
    /// They have flags and a profile of their own in their variables too.
    fn cargo(&self, what: &str) -> Command {
        let mut flags = "-C overflow-checks=off".to_owned();
        if cfg!(target_arch = "aarch64") {
            // Without it our kernel says that it can't be built, and nobody sees which flags it got.
            flags += " -C target-feature=+lse";
        }
        if cfg!(carrick_planted) {
            flags += " --cfg carrick_planted";
        }
        let mut cargo = Command::new(env!("CARGO"));
        cargo
            .current_dir(self.dir.join("theirs"))
            .args([what, "--offline", "--target-dir"])
            .arg(self.dir.join("target"))
            .env("RUSTFLAGS", flags)
            .env("CARGO_INCREMENTAL", "1")
            .env("CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS", "false");
        cargo
    }
    /// Builds their program. Our build script and its folder are where Cargo says, because an older compiler may have left
    /// others there.
    fn build(&self) -> (PathBuf, PathBuf) {
        let mut cargo = self.cargo("build");
        let done = cargo.arg("--message-format=json").output();
        let done = good(done.expect("run cargo"));
        let (mut script, mut out) = (None, None);
        for line in done.lines() {
            let said: Value = serde_json::from_str(line).expect("what Cargo says");
            let package = said["package_id"].as_str().unwrap_or_default();
            if !package.contains("/carrick-linux#") {
                continue;
            }
            if said["reason"] == "build-script-executed" {
                out = said["out_dir"].as_str().map(PathBuf::from);
            } else if said["target"]["kind"][0] == "custom-build" {
                script = said["filenames"][0].as_str().map(PathBuf::from);
            }
        }
        script.zip(out).expect("our build script has run")
    }
    /// What `linux()` takes in.
    fn kernel(&self) -> Vec<u8> {
        fs::read(self.out.join("carrick-kernel-linux")).expect("a kernel")
    }
}
/// What it printed, if all went well.
fn good(done: Output) -> String {
    let said = String::from_utf8_lossy(&done.stderr);
    assert!(done.status.success(), "{said}");
    String::from_utf8(done.stdout).expect("a text")
}
/// Makes `to` the same as `from`. A file that is the same already keeps its time, or Cargo would build it again.
fn mirror(from: &Path, to: &Path) {
    if !from.is_dir() {
        return write(to, &fs::read(from).expect("one of our files"));
    }
    fs::create_dir_all(to).expect("a folder");
    let names = |dir: &Path| -> BTreeSet<OsString> {
        let all = fs::read_dir(dir).expect("a folder's names");
        all.map(|one| one.expect("a name").file_name()).collect()
    };
    let ours = names(from);
    for gone in names(to).difference(&ours).map(|name| to.join(name)) {
        let gone = if gone.is_dir() {
            fs::remove_dir_all(gone)
        } else {
            fs::remove_file(gone)
        };
        gone.expect("take away what we no longer have");
    }
    for name in ours {
        mirror(&from.join(&name), &to.join(&name));
    }
}
fn write(file: &Path, bytes: &[u8]) {
    if fs::read(file).ok().as_deref() != Some(bytes) {
        fs::write(file, bytes).expect("a file of theirs")
    }
}

/// Whatever flags, profile and config file they have, their kernel is the same as in our own build, and it starts a program.
#[test]
fn somebody_elses_crate() {
    let theirs = theirs();
    let left = theirs.dir.join("their builds").join(KERNEL);
    assert!(
        !left.exists(),
        "the kernel was built in their folder, {left:?}"
    );
    let own = build_kernel_as("release", "carrick-kernel-linux", "carrick-kernel-linux");
    assert!(
        theirs.kernel == own,
        "another kernel than ours: {:?}",
        theirs.out
    );

    let arch = TargetArch::host().expect("a CPU that we know");
    // Their image is a folder with one program in it.
    let image = theirs.dir.join("image");
    fs::create_dir_all(&image).expect("a folder");
    let hello = image.join("hello");
    let program = committed_bytes(named("hello"), arch).expect("a program");
    fs::write(&hello, program).expect("a program in their image");
    #[expect(
        clippy::disallowed_methods,
        reason = "nobody runs this file here: it goes into an image"
    )]
    let anybody_runs_it = Permissions::from_mode(0o755);
    fs::set_permissions(&hello, anybody_runs_it).expect("a program that runs");
    let done = theirs.cargo("run").arg("--").arg(image).output();
    assert_eq!(good(done.expect("run cargo")), "hello from carrick\n");
}

/// The runner of the planted mistakes looks for this name, or these tests would run beside others.
#[test]
fn another_program_has_our_machine() {
    let exe = env::current_exe().expect("this program");
    assert_eq!(uses_vm(&exe), Ok(true), "{}", exe.display());
}

/// A change in one of the crates that only the kernel uses.
#[test]
fn a_changed_kernel_is_built_again() {
    let theirs = theirs();
    let source = theirs.dir.join("ours/crates/carrick-kernel/src/process.rs");
    let before = fs::read_to_string(&source).expect("a source of the kernel");
    let new = "a new kernel stops here";
    let changed = before.replace("stop(\"", &format!("stop(\"{new}: "));
    fs::write(&source, changed).expect("a change");
    theirs.build();
    let kernel = theirs.kernel();
    fs::write(&source, before).expect("as it was");
    let mut words = kernel.windows(new.len());
    assert!(words.any(|word| word == new.as_bytes()), "an old kernel");

    // What isn't a source counts too.
    let said =
        fs::read_to_string(theirs.out.with_file_name("output")).expect("what the script said");
    let watched: Vec<_> = said
        .lines()
        .filter_map(|line| line.strip_prefix("cargo::rerun-if-changed="))
        .filter_map(|file| Path::new(file).canonicalize().ok())
        .collect();
    let leaf = if cfg!(target_arch = "x86_64") {
        "carrick-cpu-x86"
    } else {
        "carrick-cpu-arm64"
    };
    let ours = theirs.dir.join("ours").canonicalize().expect("our folder");
    for file in [
        "Cargo.toml",
        "build/kernel-file.rs",
        "crates/carrick-kernel/Cargo.toml",
        &format!("crates/{leaf}/kernel.ld"),
    ] {
        let file = ours.join(file);
        assert!(
            watched.contains(&file),
            "an old kernel after a change in {file:?}"
        );
    }
}

/// Our build script as Cargo runs it, for what Cargo can't be asked for.
fn script(theirs: &Folder) -> Command {
    let cpu = if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else {
        "aarch64"
    };
    let mut script = Command::new(&theirs.script);
    script
        .env(
            "CARGO_MANIFEST_DIR",
            theirs.dir.join("ours/crates/carrick-linux"),
        )
        .env("CARGO_CFG_TARGET_ARCH", cpu)
        .env("CARGO", env!("CARGO"))
        .env("RUSTC", "rustc")
        .env("OUT_DIR", &theirs.out);
    if cfg!(carrick_planted) {
        script.env("CARGO_CFG_CARRICK_PLANTED", "");
    }
    script
}

/// Nobody has ever fetched anything here, and Cargo may not ask.
#[test]
fn the_kernel_needs_no_internet() {
    let theirs = theirs();
    let home = theirs.dir.join("an empty home");
    let _ = fs::remove_dir_all(&home);
    fs::create_dir(&home).expect("a folder");
    let done = script(&theirs).env("CARGO_HOME", &home).output();
    let done = done.expect("run the build script");
    let said = String::from_utf8_lossy(&done.stdout);
    assert!(
        done.status.success(),
        "it needs more than what is here: {said}"
    );
}

/// The Finder of a Mac has been in the folder of our crates. Cargo itself passes over such a file.
#[test]
fn what_isnt_a_crate_is_left_alone() {
    let theirs = theirs();
    let file = theirs.dir.join("ours/crates/.DS_Store");
    fs::write(&file, b"\0\0\0\x01Bud1").expect("a stray file");
    let done = script(&theirs).output();
    fs::remove_file(&file).expect("as it was");
    let done = done.expect("run the build script");
    let said = String::from_utf8_lossy(&done.stdout);
    assert!(
        done.status.success(),
        "a stray file stops the build: {said}"
    );
}

/// The build script asks this compiler where its own library for the kernel's CPU is, and hears of no such folder.
#[test]
fn a_rust_that_lacks_the_target_says_so() {
    let theirs = theirs();
    let done = script(&theirs)
        .env("CARGO", "false")
        .env("RUSTC", "echo")
        .output();
    let done = done.expect("run the build script");
    let said = String::from_utf8_lossy(&done.stdout);
    let says = format!("this Rust can't build it yet. Run: rustup target add {KERNEL}\n");
    assert!(
        said.starts_with("cargo::error=") && said.ends_with(&says),
        "nobody says what to do: {said}"
    );
    assert!(!done.status.success(), "the build goes on");
}
