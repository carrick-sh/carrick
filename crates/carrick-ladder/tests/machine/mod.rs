//! Builds one of the ladder's own kernel files, and starts machines with it.
use carrick_bare::{End, TestKernel, TestSpec, passes as passes_on, run as run_on};
#[cfg(target_os = "macos")]
use carrick_hvf::Hvf as Machine;
#[cfg(target_os = "linux")]
use carrick_kvm::{Kvm as Machine, KvmOptions};
use carrick_machine::{Backend, Crash, HaltCode};
use std::{
    fs,
    process::Command,
    sync::{Mutex, PoisonError},
};

/// As fast as the product, and with every check on.
pub fn kernel(bin: &str, tests: &'static [TestSpec]) -> TestKernel {
    let target = if cfg!(target_arch = "x86_64") {
        "x86_64-unknown-none"
    } else {
        "aarch64-unknown-none-softfloat"
    };
    let out = Command::new(env!("CARGO"))
        .args([
            "build",
            "--locked",
            "--profile=checked",
            "--message-format=json",
        ])
        .args(["-p=carrick-ladder", "--bin", bin, "--target", target])
        // Read now, not at build time: a shared target directory may hold another checkout's test.
        .current_dir(std::env::var("CARGO_MANIFEST_DIR").expect("run it with `cargo test`"))
        .output()
        .expect("run cargo");
    let why = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{why}");
    let text = String::from_utf8(out.stdout).expect("JSON is text");
    let file = text.lines().find_map(|line| {
        let said: serde_json::Value = serde_json::from_str(line).expect("each line is JSON");
        Some(said["executable"].as_str()?.to_owned())
    });
    TestKernel {
        file: fs::read(file.expect("cargo says where it is")).expect("read it"),
        tests,
    }
}

#[cfg(target_os = "linux")]
const OPTIONS: <Machine as Backend>::Options = KvmOptions {
    kick_signal: libc::SIGUSR1,
};
#[cfg(target_os = "macos")]
const OPTIONS: <Machine as Backend>::Options = ();

/// One machine at a time: a Mac has one for each process, and each test wants its CPUs to itself.
fn alone<R>(f: impl FnOnce() -> R) -> R {
    static ONE: Mutex<()> = Mutex::new(());
    let _guard = ONE.lock().unwrap_or_else(PoisonError::into_inner);
    f()
}
pub fn passes(kernel: &TestKernel, test: &str, rounds: u32) -> End {
    passes_with(kernel, test, 2, rounds)
}
pub fn passes_with(kernel: &TestKernel, test: &str, cpus: u32, rounds: u32) -> End {
    let end = alone(|| passes_on::<Machine>(kernel, OPTIONS, test, cpus, rounds));
    println!("{test}: {end}");
    end
}
/// The guest itself stops the machine. Returns what the CPU that did so has left.
pub fn stops(kernel: &TestKernel, test: &str, cpus: u32) -> Crash {
    let mut end = alone(|| run_on::<Machine>(kernel, OPTIONS, test, cpus, 1));
    assert_eq!(end.halt, HaltCode::FATAL, "{end}");
    assert_eq!(end.crashes.len(), 1, "one CPU stops: {end}");
    end.crashes.remove(0)
}
