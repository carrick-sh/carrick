//! The ladder: every program of the list runs on carrick, and does what it does on real Linux. And what each
//! costs, as counts that must be exact.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick::{Counts, Machine, System};
use carrick_bare::build_kernel;
use carrick_ladder::{
    native::{NativeRecord, RecordStatus, compare_run, sha256_hex},
    programs::{self, LINUX, Spec},
    run::{launch, on_carrick, on_linux},
};
use carrick_wire::{Count, How};
use std::{sync::LazyLock, time::Duration};

/// It checks its own laws, and has the toy beside Linux.
static KERNEL: LazyLock<Vec<u8>> = LazyLock::new(|| build_kernel("carrick-ladder", "kernel-test"));

/// Far longer than any test takes.
const LIMIT: Duration = Duration::from_secs(120);
fn alone(test: impl FnOnce() + Send + 'static) {
    carrick_bare::alone(LIMIT, test)
}
fn machine(cpus: u32) -> Machine {
    with_memory(cpus, 64 << 20)
}
fn with_memory(cpus: u32, bytes: u64) -> Machine {
    let kernel = System::from_kernel_file(KERNEL.clone());
    let machine = Machine::builder(kernel).cpus(cpus).memory(bytes);
    machine.start(LIMIT).expect("a machine")
}
/// Nothing is left of its programs, or the kernel doesn't halt with `DONE`, and then this fails.
fn stop(machine: Machine) -> Counts {
    let stopped = machine.shutdown_counted(Duration::ZERO);
    stopped.expect("every CPU halts")
}
/// The smallest machine that has room for a program. With 2 MiB less, which is one step, it has none. So less than
/// that is free.
const SMALL: u64 = 18 << 20;
fn listed(name: &str) -> &'static Spec {
    let spec = LINUX.iter().find(|spec| spec.name == name);
    spec.expect("it is on the list")
}

/// Why a program of the list doesn't run here. Each is a promise to someone.
const NOT_HERE: [(&str, &str); 2] = [
    ("limits", "it makes a pipe of its own: slice 2"),
    (
        "lines",
        "each of its 4 million lines is a trip to the host. `against-docker` runs it",
    ),
];

/// Each has a machine of its own, so that one that breaks it takes nobody else along.
#[test]
fn every_listed_program_ran() {
    alone(|| {
        let mut wrong = Vec::new();
        let mut ran = 0;
        for spec in LINUX {
            if NOT_HERE.iter().any(|(name, _)| *name == spec.name) {
                continue;
            }
            let linux = on_linux(spec);
            let machine = machine(2);
            let counts = match on_carrick(&machine, spec) {
                Ok(carrick) => {
                    if let Err(why) = compare_run(&linux, &linux.kernel, &carrick) {
                        wrong.push(format!("{}: {why:?}", spec.name))
                    }
                    stop(machine)
                }
                Err(why) => {
                    wrong.push(format!("{}: {why:?}", spec.name));
                    continue;
                }
            };
            eprintln!("{}: {counts:?}", spec.name);
            assert_eq!(counts.stops, 2, "each CPU leaves the guest once, to halt");
            ran += 1;
        }
        assert!(wrong.is_empty(), "not as on Linux: {wrong:#?}");
        assert_eq!(ran + NOT_HERE.len(), LINUX.len(), "programs of the list");
        NOT_HERE.iter().for_each(|(name, _)| _ = listed(name));
    })
}
/// So that a comparison that sees nothing doesn't pass.
#[test]
fn a_program_that_must_fail_fails() {
    alone(|| {
        let machine = machine(2);
        let hello = on_carrick(&machine, listed("hello")).expect("it runs");
        let right = on_linux(listed("hello"));
        let agrees = |record: &_| compare_run(record, &right.kernel, &hello).is_ok();
        assert!(agrees(&right));
        let out = "hello from linux\n".to_owned();
        let sha = sha256_hex(out.as_bytes());
        for wrong in [
            NativeRecord {
                status: RecordStatus::Exited(0),
                ..right.clone()
            },
            NativeRecord {
                status: RecordStatus::Signalled(7),
                ..right.clone()
            },
            NativeRecord {
                stdout: Some(out),
                stdout_sha256: sha,
                ..right.clone()
            },
            NativeRecord {
                stderr_bytes: 0,
                stderr_sha256: sha256_hex(b""),
                stderr: None,
                ..right.clone()
            },
            on_linux(listed("edges")),
        ] {
            assert!(!agrees(&wrong), "that isn't what it did: {wrong:?}");
        }
        stop(machine);
    })
}

fn count(counts: &Counts, what: Count) -> u64 {
    counts.kernel[what as usize]
}
/// How many frames, objects and kernel stacks are still out in the end.
fn left(counts: &Counts) -> [u64; 3] {
    [
        (Count::FrameOut, Count::FrameBack),
        (Count::ObjectMade, Count::ObjectEnded),
        (Count::StackOut, Count::StackBack),
    ]
    .map(|(out, back)| count(counts, out) - count(counts, back))
}
/// A machine's whole life with this one program in it, which ends well.
fn life(cpus: u32, program: &str, args: &[&str]) -> Counts {
    let machine = machine(cpus);
    let spec = programs::all().find(|spec| spec.name == program);
    let running = machine.run(launch(spec.expect("one of ours"), args));
    let output = running.expect("a launch").wait_with_output();
    assert_eq!(output.expect("it runs").end.how, How::Exited);
    stop(machine)
}

/// Two for a command. For each output: `Open`, `Send` and `Close`. And `Loaded` and `Ended`.
#[test]
fn hello_makes_exactly_these_requests() {
    alone(|| {
        for _ in 0..50 {
            let counts = life(2, "hello", &[]);
            assert_eq!(count(&counts, Count::Request), 10, "requests");
            assert_eq!(count(&counts, Count::Reply), 10, "replies");
            assert_eq!(count(&counts, Count::Doorbell), counts.doorbells);
            assert!(counts.doorbells <= 10, "it rings when there is nothing");
            assert_eq!(counts.stops, 2, "each CPU leaves the guest once, to halt");
        }
        // On one CPU nothing depends on who is faster, and some of the ten go together.
        for _ in 0..10 {
            let counts = life(1, "hello", &[]);
            let trips = (count(&counts, Count::Request), counts.doorbells);
            assert_eq!(trips, (10, 6), "requests, and trips to the host");
        }
    })
}
/// Ten million calls, and the machine has done nothing that it doesn't do for a program without any.
#[test]
fn a_call_that_does_nothing_costs_nothing() {
    alone(|| {
        let mut calls = life(1, "calls", &[]);
        let nothing = life(1, "asks", &[]);
        let all = 10_000_000;
        for what in [Count::Call, Count::UnknownCall] {
            let more = count(&calls, what) - count(&nothing, what);
            assert_eq!(more, all, "{what:?}");
            calls.kernel[what as usize] -= all;
        }
        // The other one is a bigger program.
        for what in [Count::FrameOut, Count::FrameBack] {
            calls.kernel[what as usize] = count(&nothing, what)
        }
        assert_eq!(calls.kernel, nothing.kernel);
        let trips = |counts: &Counts| (counts.doorbells, counts.stops);
        assert_eq!(trips(&calls), trips(&nothing));
    })
}
/// Each has given back all that is counted. The heap isn't, so the machine is a small one: a page of it for each
/// program would be four times as much as there is.
#[test]
fn nothing_is_left_after_two_thousand_programs() {
    alone(|| {
        let after = |programs| {
            let machine = with_memory(2, SMALL);
            for n in 0..programs {
                let ran = on_carrick(&machine, listed("hello"));
                assert!(ran.is_ok(), "number {n}: {ran:?}");
            }
            left(&stop(machine))
        };
        assert_eq!(after(1_000), [0; 3], "frames, objects and kernel stacks");
        assert_eq!(after(2_000), [0; 3], "frames, objects and kernel stacks");
    })
}
/// A short `write` while nothing is on its way costs one request and one trip, and not once more.
#[test]
fn a_write_to_an_idle_stream_is_one_trip() {
    alone(|| {
        let life = |writes| {
            // `args` writes twice for each argument.
            let args = vec!["args"; writes];
            let counts = life(1, "asks", &args);
            [count(&counts, Count::Request), counts.doorbells]
        };
        let one = life(1);
        for writes in [2, 5] {
            // Each `args` writes them all, and the name.
            let more = (2 * writes * (writes + 1) - 4) as u64;
            assert_eq!(life(writes), one.map(|n| n + more), "{writes}");
        }
    })
}
