//! `carrick-mem` on this machine's real CPUs: `kernel/memory.rs` says what each test does.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick_bare::{End, TestKernel, passes as passes_on, run as run_on};
#[cfg(target_os = "macos")]
use carrick_hvf::Hvf as Machine;
#[cfg(target_os = "linux")]
use carrick_kvm::{Kvm as Machine, KvmOptions};
use carrick_ladder::kernels::MEMORY;
use carrick_machine::{Backend, HaltCode};
use std::{
    fs,
    process::Command,
    sync::{LazyLock, Mutex, PoisonError},
};

/// It is built here, as the ladder's own kernel files are: as fast as the product, and with every
/// check on.
static KERNEL: LazyLock<TestKernel> = LazyLock::new(|| {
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
        .args(["-p=carrick-ladder", "--bin=memory", "--target", target])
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
        tests: MEMORY,
    }
});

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
fn passes(test: &str, rounds: u32) -> End {
    let end = alone(|| passes_on::<Machine>(&KERNEL, OPTIONS, test, 2, rounds));
    println!("{test}: {end}");
    end
}

#[test]
fn freed_frames_are_never_read() {
    passes("freed_frames_are_never_read", 20_000);
}
/// The allocator itself stops the machine, and says why.
fn stops(test: &str, why: &str) {
    let end = alone(|| run_on::<Machine>(&KERNEL, OPTIONS, test, 1, 1));
    assert_eq!(end.halt, HaltCode::FATAL, "{end}");
    let [crash] = &end.crashes[..] else {
        panic!("one CPU stops: {end}")
    };
    assert!(crash.why.contains(why), "{end}");
}
const WRITTEN: &str = "wrote to memory after it was given back";
#[test]
fn control_written_after_it_was_freed() {
    stops("control_written_after_it_was_freed", WRITTEN);
}
#[test]
fn control_link_written_after_it_was_freed() {
    stops("control_link_written_after_it_was_freed", WRITTEN);
}
#[test]
fn control_piece_written_after_it_was_freed() {
    stops("control_piece_written_after_it_was_freed", WRITTEN);
}
#[test]
fn control_frame_given_back_twice() {
    stops(
        "control_frame_given_back_twice",
        "came back that wasn't out",
    );
}
#[test]
fn a_frame_that_claims_to_be_free() {
    passes("a_frame_that_claims_to_be_free", 200);
}
#[test]
fn stacks_are_reused() {
    passes("stacks_are_reused", 5_000);
}
#[test]
fn neighbouring_frames_or_no_memory() {
    let end = passes("neighbouring_frames_or_no_memory", 1_000);
    let [_, _, refused, long, single, ..] = end.out;
    println!("{refused} refused; then {long} of 2 MiB, or {single} single frames");
}
#[test]
fn the_last_ref_ends_at_a_drain_point() {
    passes("the_last_ref_ends_at_a_drain_point", 5_000);
}
#[test]
fn collections_keep_what_they_hold() {
    passes("collections_keep_what_they_hold", 20);
}
#[test]
fn an_empty_space_gives_back_its_root() {
    passes("an_empty_space_gives_back_its_root", 20_000);
}
#[test]
fn a_right_goes_everywhere() {
    passes("a_right_goes_everywhere", 20_000);
}
#[test]
fn a_change_costs_one_flush() {
    passes("a_change_costs_one_flush", 100);
}
#[test]
fn a_right_that_is_added_works_at_once() {
    passes("a_right_that_is_added_works_at_once", 20_000);
}
#[test]
fn a_space_gives_back_every_frame() {
    passes("a_space_gives_back_every_frame", 300);
}
#[test]
fn a_transfer_stops_at_a_hole() {
    passes("a_transfer_stops_at_a_hole", 5_000);
}
#[test]
fn a_copy_carries_on_where_it_stopped() {
    passes("a_copy_carries_on_where_it_stopped", 1_000);
}
#[test]
fn control_copy_into_another_space() {
    stops(
        "control_copy_into_another_space",
        "slice 2: another program's memory",
    );
}
#[test]
fn what_a_space_refuses() {
    passes("what_a_space_refuses", 100);
}
#[test]
fn code_runs_whichever_way_it_comes() {
    passes("code_runs_whichever_way_it_comes", 5_000);
}
#[test]
fn code_runs_once_it_may() {
    passes("code_runs_once_it_may", 5_000);
}
