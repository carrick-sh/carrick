//! The whole line: a program in a kernel in a machine in this process, and its output here. Everything on the
//! way is what ships: `carrick`, `carrick-kernel` and a real CPU.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick::{Counts, Error, Kept, LaunchSpec, Machine, Running, StartError, Stdio, System};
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
    with_cpus(2)
}
fn with_cpus(cpus: u32) -> Machine {
    let kernel = System::from_kernel_file(KERNEL.clone());
    let machine = Machine::builder(kernel).cpus(cpus).memory(64 << 20);
    machine.start(LIMIT).expect("a machine")
}
fn program(name: &str) -> LaunchSpec {
    let spec = PROGRAMS.iter().find(|spec| spec.name == name);
    let host = TargetArch::host().expect("one of our two CPUs");
    let code = committed_bytes(spec.expect("a toy program"), host);
    LaunchSpec {
        // More than any of them prints that ever stops.
        stdout: Stdio::Captured { most: 1 << 20 },
        ..LaunchSpec::new(TOY, code.expect("its code"))
    }
}
/// Runs it, and wants exactly this output.
fn says(machine: &Machine, name: &str, wanted: &[u8]) {
    let running = machine.run(program(name)).expect("a launch");
    let output = running.wait_with_output().expect("it ends");
    is(&output.stdout.bytes, wanted);
    assert!(!output.stdout.cut, "it wrote more than that");
    assert_eq!((output.end, output.stderr), (EXITED, Kept::default()));
}
fn is(got: &[u8], wanted: &[u8]) {
    // Pages of numbers would help nobody.
    let (len, first) = (
        got.len(),
        String::from_utf8_lossy(&got[..got.len().min(40)]),
    );
    assert!(
        got == wanted,
        "the program's output is wrong: {len} bytes, {first:?}"
    );
}
fn says_hello(machine: &Machine) {
    says(machine, "toy_hello", b"hello from toy\n")
}
const EXITED: End = End {
    how: How::Exited,
    code: 0,
};
const KILLED: End = End {
    how: How::Killed,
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
            assert!(counts.doorbells <= 7, "it rings when there is nothing");
        }
    })
}
/// On one CPU nothing depends on who is faster. So this is how often the kernel goes to the host for one line,
/// and not once more: some of its seven requests go together.
#[test]
fn the_trips_of_one_line() {
    alone(|| {
        for _ in 0..20 {
            let machine = with_cpus(1);
            says_hello(&machine);
            let counts = stop(machine);
            assert_eq!(counts.kernel[Count::Request as usize], 7);
            assert_eq!(counts.doorbells, 5, "trips to the host");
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
/// Two launches that fail, each in a part of the kernel of its own. Both programs have two streams.
fn never_run(machine: &Machine) {
    let nobodys = LaunchSpec {
        personality: PersonalityName::of(b"nobody"),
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
        let stderr = Stdio::Captured { most: 1 };
        let running = machine.run(LaunchSpec { stderr, ..spec });
        match running.expect("the kernel takes it").wait() {
            Err(Error::NotStarted(why)) => assert_eq!(why, wanted),
            other => panic!("it should have failed with {wanted:?}: {other:?}"),
        }
    }
}
/// The host hears why, and the machine goes on.
#[test]
fn a_program_that_never_runs_is_reported() {
    alone(|| {
        let machine = machine();
        never_run(&machine);
        says_hello(&machine);
        assert_eq!(left(&stop(machine)), NOTHING);
    })
}
/// The host hears of a stream on one CPU, and of the failure perhaps on the other. It would stop the machine
/// if a stream was opened after that.
#[test]
fn many_programs_that_never_run() {
    alone(|| {
        let machine = machine();
        thread::scope(|all| {
            for _ in 0..8 {
                all.spawn(|| (0..200).for_each(|_| never_run(&machine)));
            }
        });
        assert_eq!(left(&stop(machine)), NOTHING);
    })
}
/// A program that has both and writes to one.
#[test]
fn standard_error_is_a_stream_of_its_own() {
    alone(|| {
        let machine = machine();
        let running = machine.run(LaunchSpec {
            stderr: Stdio::Captured { most: 100 },
            ..program("toy_hello")
        });
        let output = running.expect("a launch").wait_with_output();
        let output = output.expect("it ends");
        is(&output.stdout.bytes, b"hello from toy\n");
        assert_eq!((output.end, output.stderr), (EXITED, Kept::default()));
        let counts = stop(machine);
        // As in the first line, and one more `Open` and `Close`.
        assert_eq!(counts.kernel[Count::Request as usize], 9);
        assert_eq!(left(&counts), NOTHING);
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
/// The host keeps only so much, and closes its end then. The program hears of that and ends, and the machine
/// goes on.
#[test]
fn a_program_that_prints_for_ever() {
    alone(|| {
        let machine = machine();
        let most = 10_000;
        let running = machine.run(LaunchSpec {
            stdout: Stdio::Captured { most },
            ..program("toy_endless")
        });
        let output = running.expect("a launch").wait_with_output();
        let output = output.expect("it ends");
        is(&output.stdout.bytes, &b"still here\n".repeat(most)[..most]);
        assert!(output.stdout.cut, "it wrote more than that");
        assert_eq!(output.end, EXITED, "it heard that nobody takes more");
        says_hello(&machine);
        assert_eq!(left(&stop(machine)), NOTHING);
    })
}
/// One that waits for another program for ever, one that prints for ever, and one on each CPU that computes and
/// never calls the kernel. And one that was started when no CPU was left for it.
#[test]
fn a_kill_ends_any_program() {
    alone(|| {
        for _ in 0..20 {
            let machine = machine();
            let all = busy(&machine);
            let late = machine.run(program("toy_hello")).expect("a launch");
            for running in all.iter().chain([&late]) {
                running.kill().expect("the kernel hears it");
            }
            for running in all {
                let output = running.wait_with_output().expect("it was running");
                assert_eq!(output.end, KILLED);
            }
            // The CPUs had something else to do, or perhaps one of the others was gone already.
            let late = late.wait_with_output();
            let never_ran = matches!(late, Err(Error::NotStarted(StartError::Killed)));
            let ran = matches!(&late, Ok(output) if [KILLED, EXITED].contains(&output.end));
            assert!(never_ran || ran, "{late:?}");
            says_hello(&machine);
            assert_eq!(left(&stop(machine)), NOTHING);
        }
    })
}
/// The same programs, and nobody kills them. The machine is to stop at once.
#[test]
fn a_stop_ends_every_program() {
    alone(|| {
        for _ in 0..20 {
            let machine = machine();
            let all = busy(&machine);
            assert_eq!(left(&stop(machine)), NOTHING);
            for running in all {
                assert_eq!(running.wait().expect("it was running"), KILLED);
            }
        }
    })
}
/// Both CPUs compute from now on, and two more programs are there.
fn busy(machine: &Machine) -> [Running; 4] {
    ["toy_token", "toy_endless", "toy_spins", "toy_spins"].map(|name| {
        let running = machine.run(LaunchSpec {
            // More than it can print meanwhile.
            stdout: Stdio::Captured { most: 1 << 30 },
            ..program(name)
        });
        let running = running.expect("a launch");
        running.loaded().expect("it runs");
        running
    })
}
#[test]
fn a_kill_for_a_program_that_is_over() {
    alone(|| {
        let machine = machine();
        let running = machine.run(program("toy_hello")).expect("a launch");
        assert_eq!(running.wait().expect("it ends"), EXITED);
        running.kill().expect("it's over already");
        assert_eq!(left(&stop(machine)), NOTHING);
        running.kill().expect("it's over already");
        assert_eq!(running.wait().expect("it has ended"), EXITED);
    })
}
/// The machine is to stop once its program has ended, and that never does.
#[test]
fn a_kill_ends_the_grace() {
    alone(|| {
        let machine = machine();
        let running = machine.run(program("toy_token")).expect("a launch");
        let other = machine.clone();
        let stops = thread::spawn(|| machine.shutdown_counted(LIMIT * 100));
        // The kernel never sees this one, but the machine says when it takes no more.
        let too_long = || LaunchSpec::new(TOY, vec![0; 1 << 20]);
        while !matches!(other.run(too_long()), Err(Error::Stopped)) {
            thread::yield_now()
        }
        running.kill().expect("it can still be killed");
        let counts = stops.join().expect("no panic").expect("both CPUs halt");
        assert_eq!(left(&counts), NOTHING);
        assert_eq!(running.wait().expect("it has loaded"), KILLED);
    })
}
/// Nobody wants the program's output, and it writes 100 times as much as a stream holds. It never hears of that,
/// and neither does the host.
#[test]
fn an_output_that_nobody_wants() {
    alone(|| {
        let machine = machine();
        for stderr in [Stdio::Null, Stdio::Captured { most: 1 }] {
            let running = machine.run(LaunchSpec {
                stdout: Stdio::Null,
                stderr,
                ..program("toy_pages")
            });
            let output = running.expect("a launch").wait_with_output();
            let output = output.expect("it ends");
            assert_eq!(output.end, EXITED, "each of its writes should be taken");
            assert_eq!((output.stdout, output.stderr), Default::default());
        }
        let counts = stop(machine);
        assert_eq!(left(&counts), NOTHING);
        // For each: a command, `Loaded` and `Ended`. The second has a stream as well: `Open` and `Close`. And
        // one more command.
        assert_eq!(counts.kernel[Count::Request as usize], 3 + 5 + 1);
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
