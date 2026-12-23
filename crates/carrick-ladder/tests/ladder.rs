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
    programs::{LINUX, Spec},
    run::{on_carrick, on_linux},
};
use std::{sync::LazyLock, time::Duration};

/// It checks its own laws, and has the toy beside Linux.
static KERNEL: LazyLock<Vec<u8>> = LazyLock::new(|| build_kernel("carrick-ladder", "kernel-test"));

/// Far longer than any test takes.
const LIMIT: Duration = Duration::from_secs(120);
fn alone(test: impl FnOnce() + Send + 'static) {
    carrick_bare::alone(LIMIT, test)
}
fn machine(cpus: u32) -> Machine {
    let kernel = System::from_kernel_file(KERNEL.clone());
    let machine = Machine::builder(kernel).cpus(cpus).memory(64 << 20);
    machine.start(LIMIT).expect("a machine")
}
/// Nothing is left of its programs, or the kernel doesn't halt with `DONE`, and then this fails.
fn stop(machine: Machine) -> Counts {
    let stopped = machine.shutdown_counted(Duration::ZERO);
    stopped.expect("every CPU halts")
}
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
