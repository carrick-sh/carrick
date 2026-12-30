//! Somebody else's kernel files run programs: `kernel_file/mod.rs`. `only_builds.rs` has what their build is like.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick::{Machine, System};
use carrick_bare::HangLimit;
use carrick_ladder::{
    native::compare_run,
    programs::named,
    run::{ANSWERS, launch, on_carrick, on_linux, watched},
};
use carrick_linux::Features;
use kernel_file::{LEAF, OF_LINUX, OF_TOY, build, build_with, only_the_toy};
use std::{fs, time::Duration};

mod kernel_file;

/// Far longer than either takes.
const LIMIT: HangLimit = HangLimit::secs(120);

/// Linked as the CPU's crate says, wherever it lies itself, it runs a program.
///
/// No mistake: the build has them, in `only_builds.rs`.
#[test]
fn a_kernel_file_from_elsewhere_runs() {
    let crates = [&OF_LINUX[..], &[LEAF]].concat();
    let (file, built) = build("their-kernel", &crates);
    let said = String::from_utf8_lossy(&built.stderr);
    assert!(built.status.success(), "no kernel file: {said}");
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

/// With no other personality than our small one, it runs a program too.
///
/// No mistake: the build has them, in `only_builds.rs`.
#[test]
fn a_kernel_file_without_linux_runs() {
    let crates = [&OF_TOY[..], &[LEAF]].concat();
    let (file, built) = build_with("their-kernel-without-linux", &crates, only_the_toy);
    let said = String::from_utf8_lossy(&built.stderr);
    assert!(built.status.success(), "no kernel file: {said}");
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
