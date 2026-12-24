//! Linux programs that become other programs, on carrick. What each says and how it ends is what real Linux has said and
//! done.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick::{Machine, System};
use carrick_bare::build_kernel;
use carrick_ladder::{
    native::{RunDigest, compare_run, record_of},
    programs::{self, Case, TargetArch},
    run::{launch_case, status},
};
use std::{sync::LazyLock, time::Duration};

/// It checks its own laws.
static KERNEL: LazyLock<Vec<u8>> = LazyLock::new(|| build_kernel("carrick-ladder", "kernel-test"));
/// Far longer than any test takes.
const LIMIT: Duration = Duration::from_secs(60);

fn alone(test: impl FnOnce() + Send + 'static) {
    // A build that waits for another one isn't what the test is timed for.
    LazyLock::force(&KERNEL);
    carrick_bare::alone(LIMIT, test)
}
fn machine(cpus: u32) -> Machine {
    let kernel = System::from_kernel_file(KERNEL.clone());
    let machine = Machine::builder(kernel).cpus(cpus).memory(64 << 20);
    machine.start(LIMIT / 2).expect("a machine")
}
/// Nothing is left of its programs, or the kernel doesn't halt with `DONE`, and then this fails.
fn stop(machine: Machine) {
    machine.shutdown(Duration::ZERO).expect("every CPU halts");
}
fn host() -> TargetArch {
    TargetArch::host().expect("one of our two CPUs")
}
fn case(name: &str) -> &'static Case {
    let case = programs::slice_2(host()).find(|case| case.name == name);
    case.expect("it is on the list")
}
/// It does what it does on Linux.
fn as_on_linux(machine: &Machine, case: &Case) {
    let running = machine.run(launch_case(case)).expect("a launch");
    let output = running.wait_with_output().expect("it runs");
    let (out, err) = (&output.stdout.bytes, &output.stderr.bytes);
    let linux = record_of(case, host()).expect("its record");
    let here = RunDigest::of(status(output.end), out, err);
    if let Err(why) = compare_run(&linux, &linux.kernel, &here) {
        panic!(
            "{}: not as on Linux: {why:?}\n{}{}",
            case.name,
            String::from_utf8_lossy(out),
            String::from_utf8_lossy(err)
        )
    }
}

/// It asks for programs that aren't there, goes on, and becomes one that is.
#[test]
fn a_program_becomes_another_one() {
    alone(|| {
        for cpus in [1, 2] {
            let machine = machine(cpus);
            for _ in 0..20 {
                as_on_linux(&machine, case("becomes"))
            }
            stop(machine)
        }
    })
}
/// Every mistake that a call can make, which of two is found, and how much there may be of everything. None of these calls
/// changes the program that makes it.
#[test]
fn what_an_exec_refuses() {
    alone(|| {
        let machine = machine(1);
        as_on_linux(&machine, case("execs"));
        stop(machine)
    })
}
/// It becomes itself four times. Each time it finds the strings that it was given, and nothing in its registers and among its
/// descriptors that it shouldn't have. The last time it gets as much as a program can.
#[test]
fn what_a_new_program_finds() {
    alone(|| {
        for cpus in [1, 2] {
            let machine = machine(cpus);
            as_on_linux(&machine, case("fresh"));
            stop(machine)
        }
    })
}
