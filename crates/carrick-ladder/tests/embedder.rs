//! Somebody else's program that runs Linux programs on carrick. It has nothing but our two crates.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick_bare::build_kernel_as;
use carrick_ladder::programs::{TargetArch, committed_path, named};
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
    sync::LazyLock,
};

const THEIRS: &str = r#"
use carrick::{LaunchSpec, Machine, Stdio};
use carrick_linux::{Program, linux};
use std::{env, error::Error, fs, io::Write, time::Duration};

fn main() -> Result<(), Box<dyn Error>> {
    let machine = Machine::new(linux(), Duration::from_secs(30))?;
    let hello = Program {
        file: fs::read(env::args().nth(1).ok_or("which program?")?)?,
        args: vec![c"hello".into()],
        ..Program::default()
    };
    let running = machine.run(LaunchSpec {
        stdout: Stdio::Captured { most: 1 << 20 },
        ..hello.into()
    })?;
    std::io::stdout().write_all(&running.wait_with_output()?.stdout.bytes)?;
    Ok(())
}
"#;

/// Their crate, once it's built and has run.
struct Built {
    /// All that our build script has made there, and the script itself.
    folder: PathBuf,
    said: String,
    printed: String,
}
/// It builds in a folder of its own, with flags and a profile of its own. They take the checks for numbers that wrap out
/// of everything.
static BUILT: LazyLock<Built> = LazyLock::new(|| {
    let ours = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let ours = ours.canonicalize().expect("our folder");
    // Cargo doesn't know which mistake is planted, so each has a folder for itself. And a name may have a space.
    let planted = env::var("CARRICK_PLANTED").unwrap_or_default();
    let planted = planted.replace("::", "-");
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("somebody else {planted}"));
    fs::create_dir_all(dir.join("src")).expect("a folder");
    let crates = ours.join("crates");
    let manifest = format!(
        "[package]\nname = \"theirs\"\nedition = \"2024\"\n[workspace]\n[dependencies]\n\
         carrick = {{ path = {:?} }}\ncarrick-linux = {{ path = {:?} }}\n",
        crates.join("carrick"),
        crates.join("carrick-linux"),
    );
    fs::write(dir.join("Cargo.toml"), manifest).expect("their manifest");
    fs::write(dir.join("src/main.rs"), THEIRS).expect("their program");
    // With the versions that we have, nothing has to come from the internet.
    fs::copy(ours.join("Cargo.lock"), dir.join("Cargo.lock")).expect("our versions");

    let arch = TargetArch::host().expect("a CPU that we know");
    let mut flags = "-C overflow-checks=off".to_owned();
    if cfg!(carrick_planted) {
        flags += " --cfg carrick_planted";
    }
    let target = dir.join("target");
    let done = Command::new(env!("CARGO"))
        .current_dir(&dir)
        .args(["run", "--release", "--offline", "--target-dir"])
        .arg(&target)
        .arg("--")
        .arg(committed_path(named("hello"), arch))
        .env("RUSTFLAGS", flags)
        .env("CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS", "false")
        .output()
        .expect("run cargo");
    let said = String::from_utf8_lossy(&done.stderr).into_owned();
    assert!(done.status.success(), "{said}");
    Built {
        folder: target.join("release/build"),
        said,
        printed: String::from_utf8_lossy(&done.stdout).into_owned(),
    }
});
impl Built {
    /// The files with this name that belong to our build script.
    fn files(&self, name: &str) -> Vec<PathBuf> {
        let all = fs::read_dir(&self.folder).expect("what their build scripts made");
        let all = all.map(|dir| dir.expect("a folder").path());
        let ours = all.filter(|dir| {
            let name = dir.file_name().unwrap_or_default().to_string_lossy();
            name.starts_with("carrick-linux-")
        });
        let files = ours.map(|dir| dir.join(name));
        let files: Vec<_> = files.filter(|file| file.is_file()).collect();
        assert!(!files.is_empty(), "nobody made {name}");
        files
    }
}

/// It starts a program, and its kernel is the same as in our own build.
#[test]
fn somebody_elses_crate() {
    assert_eq!(BUILT.printed, "hello from carrick\n", "{}", BUILT.said);
    let kernel = "carrick-kernel-linux";
    let own = build_kernel_as("release", kernel, kernel);
    for file in BUILT.files(&format!("out/{kernel}")) {
        let theirs = fs::read(&file).expect("their kernel");
        assert!(theirs == own, "another kernel than ours: {file:?}");
    }
}

/// The build script asks this compiler where its own library for the kernel's CPU is, and hears of no such folder.
#[test]
fn a_rust_that_lacks_the_target_says_so() {
    let script = &BUILT.files("build-script-build")[0];
    let out = Path::new(env!("CARGO_TARGET_TMPDIR")).join("lacks the target");
    fs::create_dir_all(&out).expect("a folder");
    let (cpu, target) = if cfg!(target_arch = "x86_64") {
        ("x86_64", "x86_64-unknown-none")
    } else {
        ("aarch64", "aarch64-unknown-none-softfloat")
    };
    let mut script = Command::new(script);
    script
        .env("CARGO", "false")
        .env("RUSTC", "echo")
        .env("OUT_DIR", &out)
        .env("CARGO_CFG_TARGET_ARCH", cpu);
    if cfg!(carrick_planted) {
        script.env("CARGO_CFG_CARRICK_PLANTED", "");
    }
    let done = script.output().expect("run the build script");
    let said = String::from_utf8_lossy(&done.stdout);
    let says = format!("this Rust can't build it yet. Run: rustup target add {target}\n");
    assert!(
        said.starts_with("cargo::error=") && said.ends_with(&says),
        "nobody says what to do: {said}"
    );
    assert!(!done.status.success(), "the build goes on");
}
