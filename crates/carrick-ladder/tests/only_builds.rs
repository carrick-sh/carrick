//! What our kernel files are like when somebody builds them. Nothing here starts a machine: these tests build, some of them for a minute, and
//! look at what comes of it. So the runner of the planted mistakes lets them run beside others, and their lists say `only_builds`.
//!
//! **Whoever wants to run one of these kernels does that in `embedder.rs` or `elsewhere.rs`.** Else `nobody_here_has_a_machine` is red.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick_bare::{build_kernel_as, build_kernel_with_names};
use carrick_elf::Elf;
use carrick_inspect::{Call, KernelImage, KernelVa, Line, Names};
#[cfg(carrick_planted)]
use carrick_ladder::mistakes;
use carrick_ladder::plant::uses_vm;
use carrick_wire::wrong;
use kernel_file::{
    LEAF, OF_LINUX, OF_TOY, TARGET, X86, all, build, build_with, only_the_toy, ours,
};
use std::{
    collections::BTreeSet,
    env, fs,
    path::Path,
    process::Command,
    sync::{LazyLock, Mutex, MutexGuard, PoisonError},
};
use theirs::{Folder, KERNEL};

mod kernel_file;
mod theirs;

/// The runner of the planted mistakes looks at the same names. A program with a machine in it would run beside others, and each would
/// disturb the others' counts.
///
/// No mistake: this program would need a machine in it for that. `AMachineHasNoName` and `ABuildStartsAMachine` have the two halves.
#[test]
fn nobody_here_has_a_machine() {
    let exe = env::current_exe().expect("this program");
    assert_eq!(
        uses_vm(&exe),
        Ok(false),
        "it only builds, and has a machine in it"
    );
}

/// One test at a time has it. Their program does nothing, because nobody here runs it.
fn theirs() -> MutexGuard<'static, Folder> {
    static ONE: LazyLock<Mutex<Folder>> =
        LazyLock::new(|| Mutex::new(Folder::new("fn main() {}\n")));
    ONE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whatever flags, profile and config file they have, their kernel is the same as in our own build. `embedder.rs` starts a program with it.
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

/// It's linked as the CPU's crate says, wherever it lies itself. `elsewhere.rs` runs a program with it.
#[test]
fn a_kernel_file_from_elsewhere() {
    let crates = [&OF_LINUX[..], &[LEAF]].concat();
    let (file, built) = build("their-kernel", &crates);
    let said = String::from_utf8_lossy(&built.stderr);
    assert!(
        built.status.success(),
        "no kernel file from elsewhere: {said}"
    );
    assert!(file.is_file(), "nobody finds it: {file:?}")
}

/// The core stands by itself: with no other personality than our small one, there is a kernel file, and `elsewhere.rs` runs a program with it. Nothing that
/// goes into it is a crate of Linux's. Whoever writes a personality has to do no more than this.
#[test]
fn a_kernel_file_without_linux() {
    let name = "their-kernel-without-linux";
    let mut crates = [&OF_TOY[..], &[LEAF]].concat();
    if wrong!(TheToyBringsLinux) {
        crates.push("carrick-linux-abi")
    }
    let (_, built) = build_with(name, &crates, only_the_toy);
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

const OURS: carrick_elf::Machine = if cfg!(target_arch = "x86_64") {
    carrick_elf::Machine::X86_64
} else {
    carrick_elf::Machine::AARCH64
};
/// The compiler mixes code of several functions, and a line may be another file's than the function that it stands in. All functions here are of one
/// module, by the linker's names for them, so all of them stand in its file.
#[test]
fn each_function_has_one_file() {
    /// As the linker writes `carrick_guest_linux::args::`.
    const MODULE: &[u8] = b"_ZN19carrick_guest_linux4args";
    const FILE: &str = "carrick-guest-linux/src/args.rs";
    let kernel = "carrick-kernel-linux";
    let kernel = build_kernel_with_names("release", kernel, kernel);
    let elf = Elf::parse(&kernel, OURS).expect("a kernel");
    let names = KernelImage::parse(&kernel).and_then(|image| Names::of(&image));
    let names = names.expect("its names");
    let (mut others, mut mixed) = (BTreeSet::new(), 0);
    for (symbol, _) in elf.symbols().filter(|(_, name)| name.starts_with(MODULE)) {
        for at in symbol.at.0..symbol.at.0 + symbol.len {
            let mut functions = names.at(Call::At(KernelVa(at)));
            // The others have been put into this one.
            let Some(own) = functions.pop() else { continue };
            let elsewhere =
                |line: &Line| own.declared.as_ref().is_some_and(|d| d.file != line.file);
            mixed += usize::from(own.line.as_ref().is_some_and(elsewhere));
            if !own.is_in(FILE) {
                others.insert(own.to_string());
            }
        }
    }
    assert_eq!(others, BTreeSet::new(), "in which files one function is");
    assert!(
        mixed > 0,
        "no line is another file's, so this test sees nothing"
    );
}
/// A shipped kernel has no names in its file. The one with names is built apart, and it has to be the same kernel, or each address would mean
/// something else.
#[test]
fn a_file_with_names_is_the_same_kernel() {
    let kernel = "carrick-kernel-linux";
    let ships = build_kernel_as("release", kernel, kernel);
    let named = build_kernel_with_names("release", kernel, kernel);
    let [ships, named] = [&ships, &named].map(|file| {
        let image = KernelImage::parse(file).expect("a kernel");
        image.id()
    });
    assert_eq!(ships, named, "a machine loads other bytes");
}
/// How to follow a stack is only for tools on the host. So the file that ships doesn't carry it, though its code is compiled with it.
#[test]
fn only_a_file_with_names_has_the_tables() {
    let kernel = "carrick-kernel-linux";
    let has_tables = |file: &[u8]| {
        let elf = Elf::parse(file, OURS).expect("a kernel");
        elf.section(".eh_frame").is_some_and(|all| !all.is_empty())
    };
    let named = build_kernel_with_names("release", kernel, kernel);
    assert!(has_tables(&named), "nobody could follow a stack");
    let ships = build_kernel_as("release", kernel, kernel);
    assert!(!has_tables(&ships), "the file that ships has the tables");
}
