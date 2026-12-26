//! Linux programs that become other programs, on carrick. What each says and how it ends is what real Linux has said and
//! done.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick::{Counts, LaunchSpec, Machine, Output, System};
use carrick_bare::{HangLimit, build_kernel};
use carrick_ladder::{
    gets_on::{GetsOn, Limits, Work},
    native::{RecordStatus, RunDigest, compare_run, record_of},
    programs::{self, Case, TargetArch, committed_bytes},
    run::{image_of, launch_case, launch_file, loaded_by, runs, status, watched, without_code},
};
use carrick_linux::{Container, Image};
use carrick_wire::{Count, How};
use std::{
    hint::spin_loop,
    sync::{
        LazyLock,
        mpsc::{RecvTimeoutError, channel},
    },
    thread,
    time::{Duration, Instant},
};

/// It checks its own laws.
static KERNEL: LazyLock<Vec<u8>> = LazyLock::new(|| build_kernel("carrick-ladder", "kernel-test"));
/// Far longer than any test takes.
const LIMIT: HangLimit = HangLimit::secs(60);
/// For a program that takes minutes on a busy host.
const LONG: Limits = Limits {
    silent: Duration::from_secs(60),
    at_all: Duration::from_secs(240),
};

fn alone(test: impl FnOnce() + Send + 'static) {
    // A build that waits for another one isn't what the test is timed for.
    LazyLock::force(&KERNEL);
    carrick_bare::alone(LIMIT, test)
}
fn machine(cpus: u32) -> Machine {
    with_memory(cpus, 64 << 20)
}
fn with_memory(cpus: u32, bytes: u64) -> Machine {
    let kernel = System::from_kernel_file(KERNEL.clone());
    let machine = Machine::builder(kernel).cpus(cpus).memory(bytes);
    watched(machine.start(LIMIT.time() / 2).expect("a machine"))
}
/// How many frames, pieces of the heap and kernel stacks are still out in the end.
fn left(counts: &Counts) -> [u64; 3] {
    let count = |what: Count| counts.kernel[what as usize];
    [
        (Count::FrameOut, Count::FrameBack),
        (Count::PieceOut, Count::PieceBack),
        (Count::StackOut, Count::StackBack),
    ]
    .map(|(out, back)| count(out) - count(back))
}
/// Nothing is left of its programs, or the kernel doesn't halt with `DONE`, and then this fails.
fn stop(machine: Machine) -> Counts {
    let stopped = machine.shutdown_counted(Duration::ZERO);
    stopped.expect("every CPU halts")
}
fn host() -> TargetArch {
    TargetArch::host().expect("one of our two CPUs")
}
fn case(name: &str) -> &'static Case {
    let case = programs::slice_2(host()).find(|case| case.name == name);
    case.expect("it is on the list")
}
/// A program that becomes itself, and which way it goes there: from its own file, or from one that wants to be loaded by it. Then
/// each `execve` reads two files, as with `ld.so`.
#[derive(Clone, Copy, Debug)]
enum Often {
    Itself,
    AsAnInterpreter,
}
impl Often {
    fn launch(self, case: &Case) -> LaunchSpec {
        static LOADS: LazyLock<Image> = LazyLock::new(|| {
            let itself = committed_bytes(programs::named("often"), host()).expect("its file");
            image_of(vec![
                runs("often", loaded_by(c"/itself")),
                runs("itself", itself),
            ])
        });
        let mut launch = launch_case(case);
        if let Often::AsAnInterpreter = self {
            let other = Container::new(LOADS.clone()).command(["any"]);
            launch.image = other.launch().expect("a command").image
        }
        launch
    }
}
/// It does what it does on Linux.
fn as_on_linux(machine: &Machine, case: &Case) {
    launched_as_on_linux(machine, case, launch_case(case))
}
fn launched_as_on_linux(machine: &Machine, case: &Case, launch: LaunchSpec) {
    let running = machine.run(launch).expect("a launch");
    said_as_on_linux(case, &running.wait_with_output().expect("it runs"))
}
/// The same for one that has hundreds of children, one after the other. It takes a second or two, and beside other work it may take
/// minutes. Without a signal that it waits for, a child becomes itself for ever, and [`LONG`] ends that.
fn as_on_linux_in_its_own_time(machine: &Machine, case: &Case) {
    let work = || {
        let count = |what| machine.count_so_far(what);
        Work(count(Count::Call) + count(Count::Fault))
    };
    let running = machine.run(launch_case(case)).expect("a launch");
    let (tell, ended) = channel();
    let waits = thread::spawn(move || tell.send(running.wait_with_output()));
    let mut gets_on = GetsOn::new(LONG, Instant::now(), work());
    let output = loop {
        match ended.recv_timeout(Duration::from_millis(20)) {
            Ok(output) => break output.expect("it runs"),
            Err(RecvTimeoutError::Timeout) => {
                if let Some(stuck) = gets_on.looks(Instant::now(), work()) {
                    let does = machine.give_up();
                    panic!("{} still ran {stuck}\n{does}", case.name)
                }
            }
            Err(RecvTimeoutError::Disconnected) => panic!("nobody waits for it any more"),
        }
    };
    waits.join().expect("it has told us").expect("we listen");
    said_as_on_linux(case, &output)
}
fn said_as_on_linux(case: &Case, output: &Output) {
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
            stop(machine);
        }
    })
}
/// It has started, and its first instruction isn't one. `starts where no code is` in `carrick-linux-abi/tests/program.rs` asks Linux.
/// With an interpreter nobody ever comes there: that is how `often` is loaded below.
#[test]
fn a_program_without_code_dies_at_its_first_step() {
    alone(|| {
        let machine = machine(1);
        let running = machine.run(launch_file(without_code(&[]), "empty", &[]));
        let output = running.expect("a launch").wait_with_output();
        let end = output.expect("it starts").end;
        assert_eq!(status(end), RecordStatus::Signalled(11), "SIGSEGV");
        assert_eq!(left(&stop(machine)), [0; 3], "frames, pieces and stacks");
    })
}
/// A child asks for a program that isn't there, and then becomes one that is. Its parent waits for it meanwhile, and gets what
/// the new program ends with.
#[test]
fn a_child_becomes_another_program() {
    alone(|| {
        for cpus in [1, 2] {
            let machine = machine(cpus);
            for _ in 0..20 {
                as_on_linux(&machine, case("first_program"))
            }
            stop(machine);
        }
    })
}
/// What an exec changes for the process's parent. That one can't move it to another group any more: setpgid(2). And a plain wait
/// sees it from then on, also one that sleeps already, if it was a "clone" child before.
///
/// Only on one CPU, as with `regroup` in `tests/children.rs`: `programs/another.rs` asks `/proc` whether somebody sleeps or has ended,
/// and carrick has none yet. With one CPU nobody else runs before process 1 sleeps.
#[test]
fn what_an_exec_is_to_the_parent() {
    alone(|| {
        let machine = machine(1);
        as_on_linux(&machine, case("another"));
        stop(machine);
    })
}
/// Every mistake that a call can make, which of two is found, and how much there may be of everything. None of these calls
/// changes the program that makes it.
#[test]
fn what_an_exec_refuses() {
    alone(|| {
        let machine = machine(1);
        as_on_linux(&machine, case("execs"));
        stop(machine);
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
            stop(machine);
        }
    })
}
/// What a process holds back and what waits for it is still there in the new program, for the process or for its thread, and what it
/// ignores is still ignored. No handler is. And a signal ends a process at every moment of an `execve`, 400 times.
#[test]
fn a_new_program_has_the_signals_that_wait() {
    LazyLock::force(&KERNEL);
    for cpus in [1, 2, 4] {
        // The program has its own limit. What is left of this one is for the machine's start and its end.
        let limit = HangLimit::secs(LONG.at_all.as_secs() + 60);
        carrick_bare::alone(limit, move || {
            let machine = machine(cpus);
            as_on_linux_in_its_own_time(&machine, case("carries"));
            stop(machine);
        })
    }
}
/// The smallest machine that has room for a program, as in `tests/ladder.rs`. Less than 4 MiB are free, and that is 2 KiB for
/// each of 2,000 programs.
const SMALL: u64 = 20 << 20;
/// The same process becomes the same program again and again. If anything stayed of each old one, the machine would run out.
/// If it stayed until the process ends, too.
#[test]
fn nothing_is_left_of_two_thousand_old_programs() {
    alone(|| {
        for way in [Often::Itself, Often::AsAnInterpreter] {
            let (machine, case) = (with_memory(2, SMALL), case("often"));
            launched_as_on_linux(&machine, case, way.launch(case));
            let left = left(&stop(machine));
            assert_eq!(left, [0; 3], "frames, pieces and stacks: {way:?}");
        }
    })
}
/// It would become itself for hours, and is killed somewhere in the middle, later each time. Nothing stays of the old program,
/// and nothing of the one that isn't finished yet, nor of its interpreter.
///
/// Nobody holds it at a place. Nearly every kill comes in an `execve`, and most of them are heard before the new program is
/// complete: a change of what is mapped looks for one every 2 MiB, and the new stack has 8. Only a few of
/// the 400 come after that, so `a_kill_ends_an_exec_at_each_wait` in `tests/stumble.rs` sees to that place, and this one to all
/// the others.
#[test]
fn a_kill_ends_an_exec_anywhere() {
    const ROUNDS: u32 = 400;
    alone(|| {
        let machine = machine(2);
        let ways = [Often::Itself, Often::AsAnInterpreter];
        for (n, way) in (0..ROUNDS).flat_map(|n| ways.map(|way| (n, way))) {
            let endless = Case {
                args: &["1000000000"],
                ..*case("often")
            };
            let running = machine.run(way.launch(&endless)).expect("a launch");
            running.loaded().expect("it starts");
            // All of the 2,000 in the test above take less than a second together.
            let until = Instant::now() + Duration::from_micros(1) * n;
            while Instant::now() < until {
                spin_loop()
            }
            running.kill().expect("a kill");
            let output = running.wait_with_output().expect("it ends");
            assert_eq!(output.end.how, How::Killed, "{way:?}, after {n} µs");
        }
        assert_eq!(left(&stop(machine)), [0; 3], "frames, pieces and stacks");
    })
}
