//! What slice 4 promises for very many times: `docs/design/SLICE4.md`, "Done when" of 4.3, 4.5 and 4.12. No pull request and no night has
//! the time for that, so somebody asks for these tests, one at a time:
//!
//! `cargo test --release -p carrick-ladder --test often -- --ignored --nocapture --exact NAME`
//!
//! **No test starts so many machines.** Each has two, one with two CPUs and one with four, and does half of it in each. `two_threads`
//! runs so often: each run is a container of its own, with a new process, new threads and new memory. The other two repeat inside one
//! process. What only a new machine has is its start, and that is another test's. This way shows more: whatever one time leaves behind
//! meets the next one, and the machine counts it at the end.
//!
//! `CARRICK_TIMES` asks for another number of times. Then the last line says so.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick::{LaunchSpec, Machine, Output, System};
use carrick_bare::{HangLimit, build_kernel, step};
use carrick_ladder::{
    early::SLICES,
    native::{Linux, NativeRecord, RunDigest, compare_run, early_record_of},
    programs::{Case, TargetArch},
    run::{launch_case, status, watched},
};
use carrick_wire::Count;
use std::{
    env,
    io::{self, Write},
    sync::{LazyLock, mpsc::channel},
    thread,
    time::{Duration, Instant},
};

/// It checks its own laws.
static KERNEL: LazyLock<Vec<u8>> = LazyLock::new(|| build_kernel("carrick-ladder", "kernel-test"));
/// The machines, one after the other, each with half of the runs. With two CPUs the threads of one run meet, and with four they sleep and
/// wake on CPUs that other runs have just left.
const CPUS: [u32; 2] = [2, 4];
/// So many containers run at once.
const AT_ONCE: u32 = 4;
/// Far longer than a run takes in which all threads do something and end.
const HANGS: HangLimit = HangLimit::secs(60);
/// Far longer than half a million rounds or sleeps in one process take.
const MANY_HANG: HangLimit = HangLimit::secs(3_600);
/// Longer than any of these tests should ever take. Whatever hangs is noticed by one of the two above.
const LIMIT: HangLimit = HangLimit::secs(24 * 60 * 60);

/// The threads of one process come and go, and end in each way that there is.
///
/// No mistake: it is `cases_that_run_already` with more runs, and that one has them.
#[test]
#[ignore = "it takes about 4 minutes on KVM"]
fn two_threads_a_hundred_thousand_times() {
    very_often("two_threads", 100_000)
}
/// `mutex_rounds`: four threads of a C library start, wait for a mutex, wake each other and end, and their process waits for them. The
/// rounds are in one process for each machine. A run of `first_mutex` itself takes 40 to 70 ms on real Linux too, nearly all of it for its
/// 400,000 steps under the mutex, so a million runs would take most of a day. What a round leaves out is a new process, and
/// `two_threads` has that.
///
/// No mistake: it is `cases_that_run_already` with more rounds, and that one has them.
#[test]
#[ignore = "it takes about 6 minutes on KVM"]
fn a_million_rounds_with_a_mutex() {
    in_one_process("mutex_rounds", 1_000_000, "rounds, and none was wrong")
}
/// `short_sleeps`: four threads sleep for less than 65 microseconds each time, and look at the clock before and after.
///
/// No mistake: it is `cases_that_run_already` with more sleeps, and that one has them.
#[test]
#[ignore = "it takes about half a minute on KVM"]
fn a_million_sleeps_and_none_ends_early() {
    in_one_process(
        "short_sleeps",
        1_000_000,
        "sleeps, and none ended too early",
    )
}

/// A program does something so often itself, half of it in each machine. Real Linux was asked about fewer times, and the count is the
/// only number in its answer that depends on that.
fn in_one_process(name: &'static str, times_in_all: u64, words: &'static str) {
    // Each of four threads has as many as the others.
    let half = times(times_in_all).div_ceil(2).next_multiple_of(4);
    // Its build is no part of what a test takes.
    LazyLock::force(&KERNEL);
    carrick_bare::alone(LIMIT, move || {
        let (case, linux) = already(name);
        let [fewer] = case.args else {
            panic!("how often? {case:?}")
        };
        let count: &'static str = Box::leak(half.to_string().into_boxed_str());
        let args: &'static [&'static str] = Box::leak(Box::new([count]));
        let case = Case { args, ..*case };
        let said = linux.stdout.as_ref().expect("it's short");
        assert_eq!(said.matches(fewer).count(), 1, "{said:?}");
        let right = said.replace(fewer, count);
        let begin = Instant::now();
        for cpus in CPUS {
            one_after_another(machine(cpus), &case, 1, MANY_HANG, |output| {
                let [out, err] = [&output.stdout.bytes, &output.stderr.bytes];
                let out = String::from_utf8_lossy(out);
                if out == right && err.is_empty() && status(output.end) == linux.status {
                    return Ok(());
                }
                let err = String::from_utf8_lossy(err);
                Err(format!(
                    "{out}{err}{:?}, and it should be\n{right}",
                    output.end
                ))
            });
        }
        let did = half * CPUS.len() as u64;
        says(&format!("{did} {words}"), times_in_all, did, begin)
    })
}
/// So many runs of a case, half of them in each machine. Each does what it does on Linux.
fn very_often(name: &'static str, times_in_all: u64) {
    let all = times(times_in_all);
    // Its build is no part of what a test takes.
    LazyLock::force(&KERNEL);
    carrick_bare::alone(LIMIT, move || {
        let (case, linux) = already(name);
        let begin = Instant::now();
        let runs = CPUS.map(|cpus| {
            one_after_another(machine(cpus), case, all.div_ceil(2), HANGS, |output| {
                as_on_linux(&linux, output)
            })
        });
        let runs = runs.iter().sum();
        let words = format!("{runs} runs of {name}, and each did what it does on Linux");
        says(&words, times_in_all, runs, begin)
    })
}
/// How often: as the test says, or as whoever runs it wants.
fn times(all: u64) -> u64 {
    env::var("CARRICK_TIMES").map_or(all, |n| n.parse().expect("a number"))
}
fn says(words: &str, wanted: u64, did: u64, begin: Instant) {
    let part = match did < wanted {
        true => format!(" NOT ALL: the promise is about {wanted}."),
        false => String::new(),
    };
    let took = begin.elapsed();
    // Not with `println!`: of a test that passes, nobody would see that.
    writeln!(
        io::stderr(),
        "\n{words}, on {CPUS:?} CPUs, in {took:.0?}.{part}"
    )
    .expect("our stderr")
}
/// A case of a slice that isn't done, and what Linux says to it.
fn already(name: &str) -> (&'static Case, NativeRecord) {
    let arch = TargetArch::host().expect("one of our two CPUs");
    let its = SLICES.iter().find_map(|early| {
        let case = early.run(arch).find(|case| case.name == name)?;
        Some((early, case))
    });
    let (early, case) = its.expect("it runs already");
    let now = Linux::taken(arch, early.image).expect("the runner's files are committed");
    let linux = early_record_of(case, arch, &now).expect("its record");
    (case, linux)
}
fn machine(cpus: u32) -> Machine {
    let kernel = System::from_kernel_file(KERNEL.clone());
    let machine = Machine::builder(kernel).cpus(cpus).memory(256 << 20);
    watched(machine.start(HANGS.time()).expect("a machine"))
}
fn as_on_linux(linux: &NativeRecord, output: &Output) -> Result<(), String> {
    let (out, err) = (&output.stdout.bytes, &output.stderr.bytes);
    let here = RunDigest::of(status(output.end), out, err);
    compare_run(linux, &linux.kernel, &here).map_err(|why| {
        let [out, err] = [out, err].map(|said| String::from_utf8_lossy(said));
        format!("not as on Linux: {why:?}\n{out}{err}")
    })
}
/// A machine's whole life with so many runs of this case, [`AT_ONCE`] at a time. Says how many there were. The first one that isn't right,
/// or that hangs, ends the test.
fn one_after_another(
    machine: Machine,
    case: &Case,
    runs: u64,
    hangs: HangLimit,
    is_right: impl Fn(&Output) -> Result<(), String>,
) -> u64 {
    let its = launch_case(case);
    let (tell, ended) = channel();
    let begins = || {
        let spec = LaunchSpec {
            payload: its.payload.clone(),
            image: its.image.clone(),
            stdin: its.stdin.clone(),
            ..its
        };
        let running = machine.run(spec).expect("a launch");
        let tell = tell.clone();
        thread::spawn(move || tell.send(running.wait_with_output()));
    };
    let mut begun = 0;
    for _ in 0..runs.min(AT_ONCE.into()) {
        begins();
        begun += 1
    }
    let mut done = 0;
    while done < runs {
        let Ok(output) = ended.recv_timeout(hangs.time()) else {
            let limit = hangs.time();
            let cpus = machine.give_up();
            panic!(
                "after {done} runs of {}, none has ended for {limit:?}\n{cpus}",
                case.name
            )
        };
        if let Err(why) = is_right(&output.expect("it runs")) {
            panic!("run {done} of {}: {why}", case.name)
        }
        done += 1;
        step();
        if begun < runs {
            begins();
            begun += 1
        }
    }
    let counts = machine.shutdown_counted(Duration::ZERO);
    let counts = counts.expect("every CPU halts, and the kernel finds nothing wrong");
    let count = |what: Count| counts.kernel[what as usize];
    assert_eq!(
        count(Count::UnknownCall),
        0,
        "calls that carrick doesn't know"
    );
    let left = [
        (Count::FrameOut, Count::FrameBack),
        (Count::PieceOut, Count::PieceBack),
        (Count::StackOut, Count::StackBack),
    ]
    .map(|(out, back)| count(out) - count(back));
    assert_eq!(left, [0; 3], "frames, pieces and stacks that are left");
    done
}
