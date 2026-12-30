//! One CPU, a program that makes a call which takes long, and somebody else who wants to kill it. The kernel gives way in the middle of the
//! call, and the kill ends it there. `ships` runs this with the kernel that ships too, which has no other test of a long fork or close.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick::{Machine, System};
use carrick_bare::{HangLimit, alone, build_kernel};
use carrick_ladder::{
    native::RecordStatus,
    programs,
    run::{ANSWERS, launch, status, watched},
};
use std::{sync::LazyLock, time::Duration};

static KERNEL: LazyLock<Vec<u8>> = LazyLock::new(|| build_kernel("carrick-ladder", "kernel-test"));

/// Far longer than any test takes.
const LIMIT: HangLimit = HangLimit::secs(120);
const MEMORY: u64 = 512 << 20;

/// `programs/long_calls.rs` with one of its long calls. The other process looks at the call itself when it has its turn. So this never asks
/// how long anything took, and only prints that. Once killed, a process with 60,000 mappings takes 10 ms to go, and its CPU doesn't give way
/// in between (#5306). No limit here may be so short.
#[track_caller]
fn ends_in_the_middle(call: &'static str, besides: &'static [&'static str]) {
    LazyLock::force(&KERNEL);
    alone(LIMIT, move || {
        let kernel = System::from_kernel_file(KERNEL.clone());
        let machine = Machine::builder(kernel).cpus(1).memory(MEMORY);
        let machine = watched(machine.start(LIMIT.time() / 2).expect("a machine"));
        let program = launch(programs::named("long_calls"), &[call]);
        let output = machine.run(program).expect("a launch").wait_with_output();
        let output = output.expect("it runs");
        let said = String::from_utf8_lossy(&output.stdout.bytes);
        println!("{call}:\n{said}");
        assert_eq!(status(output.end), RecordStatus::Exited(0), "{output:?}");
        let all = [
            "its end 9",
            "another process had a turn in the middle 1",
            "the call came back 0",
            "its child has run 0",
            "another child is there -10",
        ];
        for line in all.iter().chain(besides) {
            assert!(
                said.lines().any(|said| said == *line),
                "a long {call} on one CPU: not {line:?}, but\n{said}"
            )
        }
        let stopped = machine.shutdown_counted(Duration::ZERO, ANSWERS.time());
        stopped.expect("every CPU halts");
    })
}
#[test]
fn a_kill_comes_in_the_middle_of_a_long_fork() {
    ends_in_the_middle("fork", &[])
}
#[test]
fn a_kill_comes_in_the_middle_of_a_long_close() {
    ends_in_the_middle(
        "close",
        &["the last one closed before the one in the middle 1"],
    )
}
/// The program that only computes loses its CPU after each slice. If this one is red, the two above say nothing about calls.
/// No mistake: every test with two programs on one CPU notices a slice that never ends. This one shows what a wait is like without a call.
#[test]
fn a_kill_ends_whoever_computes() {
    ends_in_the_middle("computes", &[])
}
