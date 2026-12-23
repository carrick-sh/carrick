//! The whole line: a program in a kernel in a machine in this process, and its output here. Everything on the
//! way is what ships: `carrick`, `carrick-kernel` and a real CPU.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick::{Counts, Error, LaunchSpec, Machine, StartError, Stdio, System};
use carrick_bare::build_kernel;
use carrick_ladder::{
    programs::{TOY as PROGRAMS, TargetArch, committed_bytes},
    toy::TOY,
};
use carrick_wire::{Count, End, How, PersonalityName};
use std::{sync::LazyLock, thread, time::Duration};

static KERNEL: LazyLock<Vec<u8>> = LazyLock::new(|| build_kernel("carrick-ladder", "kernel-test"));

/// Far longer than any test takes.
const LIMIT: Duration = Duration::from_secs(30);
fn alone(test: impl FnOnce() + Send + 'static) {
    carrick_bare::alone(LIMIT, test)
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
/// Runs it, and wants exactly this output.
fn says(machine: &Machine, name: &str, wanted: &[u8]) {
    let running = machine.run(program(name)).expect("a launch");
    let output = running.wait_with_output().expect("it ends");
    let same = output.stdout == wanted;
    // Pages of numbers would help nobody.
    let got = String::from_utf8_lossy(&output.stdout[..output.stdout.len().min(40)]);
    let len = output.stdout.len();
    assert!(same, "the program's output is wrong: {len} bytes, {got:?}");
    assert_eq!((output.end, output.stderr.len()), (EXITED, 0));
}
fn says_hello(machine: &Machine) {
    says(machine, "toy_hello", b"hello from toy\n")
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
/// How many frames, objects and kernel stacks are still out in the end.
fn left(counts: &Counts) -> [u64; 3] {
    [
        (Count::FrameOut, Count::FrameBack),
        (Count::ObjectMade, Count::ObjectEnded),
        (Count::StackOut, Count::StackBack),
    ]
    .map(|(out, back)| counts.kernel[out as usize] - counts.kernel[back as usize])
}

const NOTHING: [u64; 3] = [0; 3];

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
        assert_eq!(left(&stop(machine)), NOTHING);
    })
}

/// Each call writes twice as much as the stream holds, so the writer has to wait for the host in between.
#[test]
fn a_full_stream_makes_the_writer_wait() {
    alone(|| {
        let mut wanted = program("toy_pages").payload;
        wanted.resize(4096, 0);
        wanted.extend((0..512_u64).flat_map(|n| carrick_wire::bytes_of(&n).to_vec()));
        wanted.truncate(8177);
        let machine = machine();
        says(&machine, "toy_pages", &wanted.repeat(100));
        assert_eq!(left(&stop(machine)), NOTHING);
    })
}
/// Nobody wants the program's output any more. It hears of that, or it would go on for ever.
#[test]
fn a_closed_host_end_is_an_error_and_no_hang() {
    alone(|| {
        let machine = machine();
        let running = machine.run(program("toy_endless")).expect("a launch");
        running.loaded().expect("it runs");
        drop(running);
        let counts = machine.shutdown_counted(LIMIT).expect("both CPUs halt");
        assert_eq!(left(&counts), NOTHING);
    })
}
/// They end at any moment, and there is only one slot to say so.
#[test]
fn many_programs_side_by_side() {
    alone(|| {
        let machine = machine();
        thread::scope(|all| {
            for _ in 0..8 {
                all.spawn(|| (0..100).for_each(|_| says_hello(&machine)));
            }
        });
        let counts = stop(machine);
        assert_eq!(left(&counts), NOTHING);
        // For each: a command, `Open`, `Send`, `Close`, `Loaded` and `Ended`. And one more command.
        assert_eq!(counts.kernel[Count::Request as usize], 6 * 800 + 1);
    })
}
