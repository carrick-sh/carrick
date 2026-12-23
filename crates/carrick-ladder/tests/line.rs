//! The whole line: a program in a kernel in a machine in this process, and its output here. Everything on the
//! way is what ships: `carrick`, `carrick-kernel` and a real CPU.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick::{Counts, Error, LaunchSpec, Machine, Output, StartError, Stdio, System};
use carrick_bare::build_kernel;
use carrick_ladder::{
    programs::{TOY as PROGRAMS, TargetArch, committed_bytes},
    toy::TOY,
};
use carrick_wire::{Count, End, How, PersonalityName};
use std::{
    sync::{LazyLock, Mutex, PoisonError},
    time::Duration,
};

static KERNEL: LazyLock<Vec<u8>> = LazyLock::new(|| build_kernel("carrick-ladder", "kernel-test"));

/// A Mac's process has one machine at a time.
fn alone<R>(test: impl FnOnce() -> R) -> R {
    static ONE: Mutex<()> = Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(PoisonError::into_inner);
    test()
}
fn machine() -> Machine {
    let kernel = System::from_kernel_file(KERNEL.clone());
    let machine = Machine::builder(kernel).cpus(2).memory(64 << 20).start();
    machine.expect("a machine")
}
fn program(name: &str) -> LaunchSpec {
    let spec = PROGRAMS.iter().find(|spec| spec.name == name);
    let host = TargetArch::host().expect("one of our two CPUs");
    LaunchSpec {
        personality: TOY,
        payload: committed_bytes(spec.expect("a toy program"), host).expect("its code"),
        stdout: Stdio::Captured,
        stderr: Stdio::Null,
    }
}
fn says_hello(machine: &Machine) {
    let hello = machine.run(program("toy_hello")).expect("a launch");
    let Output {
        end,
        stdout,
        stderr,
    } = hello.wait_with_output().expect("it ends");
    let stdout = String::from_utf8_lossy(&stdout);
    assert_eq!(stdout, "hello from toy\n", "the program's output");
    assert_eq!((end, stderr.len()), (EXITED, 0));
}
const EXITED: End = End {
    how: How::Exited,
    code: 0,
};
/// Nothing is left of its programs, or the kernel doesn't halt with `DONE`, and then this fails.
fn stop(machine: Machine) -> Counts {
    machine
        .shutdown_counted(Duration::ZERO)
        .expect("both CPUs halt")
}
/// How many are still out in the end.
fn left(counts: &Counts) -> [u64; 3] {
    [
        (Count::FrameOut, Count::FrameBack),
        (Count::ObjectMade, Count::ObjectEnded),
        (Count::StackOut, Count::StackBack),
    ]
    .map(|(out, back)| counts.kernel[out as usize] - counts.kernel[back as usize])
}

#[test]
fn the_first_line() {
    alone(|| {
        for _ in 0..100 {
            let machine = machine();
            says_hello(&machine);
            let counts = stop(machine);
            let count = |what: Count| counts.kernel[what as usize];
            // Two for a command, `Open`, `Send`, `Close`, `Loaded` and `Ended`.
            assert_eq!(count(Count::Request), 7, "the kernel's requests");
            assert_eq!(count(Count::Reply), 7, "the host's replies");
            assert_eq!(count(Count::Doorbell), counts.doorbells);
        }
    })
}
#[test]
fn a_second_program_leaves_no_more_than_the_first() {
    alone(|| {
        let after = |programs| {
            let machine = machine();
            (0..programs).for_each(|_| says_hello(&machine));
            left(&stop(machine))
        };
        assert_eq!(after(1), after(2), "frames, objects and kernel stacks");
    })
}
/// The host hears why, and the machine goes on.
#[test]
fn a_program_that_never_runs_is_reported() {
    alone(|| {
        let machine = machine();
        let nobodys = LaunchSpec {
            personality: PersonalityName::new("nobody"),
            ..program("toy_hello")
        };
        let too_long = LaunchSpec {
            payload: vec![0; 257],
            ..program("toy_hello")
        };
        for (spec, wanted) in [
            (nobodys, StartError::NoPersonality),
            (too_long, StartError::BadProgram),
        ] {
            let running = machine.run(spec).expect("the kernel takes it");
            match running.wait() {
                Err(Error::NotStarted(why)) => assert_eq!(why, wanted),
                other => panic!("it should have failed with {wanted:?}: {other:?}"),
            }
        }
        says_hello(&machine);
        assert_eq!(left(&stop(machine)), [0; 3], "frames, objects and stacks");
    })
}
