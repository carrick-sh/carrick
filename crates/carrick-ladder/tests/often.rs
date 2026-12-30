//! What slice 4 promises for very many times: `docs/design/SLICE4.md`, "Done when" of 4.4, 4.5 and 4.12. No pull request and no night has
//! the time for that, so somebody asks for these tests, one at a time:
//!
//! `cargo test --release -p carrick-ladder --test often -- --ignored --nocapture --exact NAME`
//!
//! **No test starts so many machines.** Each has two, one with two CPUs and one with four, and does half of it in each. `two_threads`
//! runs so often: each run is a container of its own, with a new process, new threads and new memory. The other two repeat inside a
//! process, 10,000 or 20,000 times in each. What only a new machine has is its start, and that is another test's. This way shows more:
//! whatever one time leaves behind meets the next one, and the machine counts it at the end.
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
    run::{ANSWERS, launch_case, status, watched},
};
use carrick_wire::Count;
use std::{
    collections::BTreeMap,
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
const AT_ONCE: u64 = 4;
/// Far longer than one run takes. The longest, 10,000 rounds, take 4 seconds on KVM.
const HANGS: HangLimit = HangLimit::secs(60);
/// Longer than any of these tests should ever take. A run that hangs is noticed by the one above.
const LIMIT: HangLimit = HangLimit::secs(60 * 60);

/// The threads of one process come and go, and end in each way that there is.
///
/// No mistake: it is `cases_that_run_already` with more runs, and that one has them.
#[test]
#[ignore = "it takes about 4 minutes on KVM"]
fn two_threads_a_hundred_thousand_times() {
    very_often("two_threads", 100_000)
}
/// `mutex_rounds`: four threads of a C library start, wait for a mutex, wake each other and end, and their process waits for them.
/// A run of `first_mutex` itself takes 40 to 70 ms on real Linux too, nearly all of it for its 400,000 steps under the mutex, so a million
/// runs would take most of a day. What a round leaves out is a new process, and `two_threads` has that.
///
/// No mistake: it is `threads_sleep_until_a_mutex_is_free` with more rounds, and that one has it.
#[test]
#[ignore = "it takes about 6 minutes on KVM"]
fn a_million_rounds_with_a_mutex() {
    many_in_each(&ROUNDS, 1_000_000)
}
/// If `futex` came back at once each time, the C library would ask again, and every sum would be right. So the machine counts who sleeps.
#[test]
fn threads_sleep_until_a_mutex_is_free() {
    many_in_each(&ROUNDS, 400)
}
/// `short_sleeps`: four threads sleep for less than 65 microseconds each time, and look at the clock before and after.
///
/// Whether a sleep ends a tick too late is asked where a test sets the time: `tests/fake_linux/sleeping.rs`. On a real CPU nobody looks.
///
/// No mistake: it is `cases_that_run_already` with more sleeps, and that one has `ASleepEndsEarly`.
#[test]
#[ignore = "it takes about half a minute on KVM"]
fn a_million_sleeps_and_none_ends_early() {
    many_in_each(&SLEEPS, 1_000_000)
}

/// A program that does something many times itself.
struct Repeats {
    name: &'static str,
    /// So often in one process. It takes a few seconds at most, so a hang is noticed soon.
    in_each: u64,
    /// So often a thread has to sleep for each time, or more, and its end is no sleep.
    sleeps: Sleeps,
    words: &'static str,
}
/// Fewer sleeps than this say that hardly anybody had to wait.
struct Sleeps {
    /// So many sleeps for so many times.
    least: (u64, u64),
    /// The threads that end each time. The kernel counts that as it counts a sleep.
    ends: u64,
}
/// On KVM threads sleep 10 times in each round. Each of the four has to wait at least once.
const ROUNDS: Repeats = Repeats {
    name: "mutex_rounds",
    in_each: 10_000,
    sleeps: Sleeps {
        least: (4, 1),
        ends: 4,
    },
    words: "rounds, and none was wrong",
};
/// On KVM 99 in 100 of these sleeps really are one. The shortest may be over before anybody can sleep.
const SLEEPS: Repeats = Repeats {
    name: "short_sleeps",
    in_each: 20_000,
    sleeps: Sleeps {
        least: (1, 2),
        ends: 0,
    },
    words: "sleeps, and none ended too early",
};

/// One process after the other, half of them in each machine. Real Linux was asked about fewer times, and the count is the only number in
/// the program's answer that depends on that.
fn many_in_each(its: &'static Repeats, times_in_all: u64) {
    // Each of four threads has as many as the others.
    let half = times(times_in_all).div_ceil(2).next_multiple_of(4);
    let in_each = its.in_each.min(half);
    let runs = half.div_ceil(in_each);
    // Its build is no part of what a test takes.
    LazyLock::force(&KERNEL);
    carrick_bare::alone(LIMIT, move || {
        let (case, linux) = already(its.name);
        let [fewer] = case.args else {
            panic!("how often? {case:?}")
        };
        let count: &'static str = Box::leak(in_each.to_string().into_boxed_str());
        let args: &'static [&'static str] = Box::leak(Box::new([count]));
        let case = Case { args, ..*case };
        let said = linux.stdout.as_ref().expect("it's short");
        assert_eq!(said.matches(fewer).count(), 1, "{said:?}");
        let right = said.replace(fewer, count);
        let begin = Instant::now();
        let did = runs * in_each;
        let slept = CPUS.map(|cpus| {
            let left_their_cpu = one_after_another(cpus, &case, (runs, 1), |output| {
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
            let slept = left_their_cpu.saturating_sub(did * its.sleeps.ends);
            let (least, of) = its.sleeps.least;
            assert!(
                slept * of >= did * least,
                "in {did} times on {cpus} CPUs, threads have slept {slept} times. That should be at least {least} for each {of}"
            );
            slept
        });
        let words = format!(
            "{} {} (slept {slept:?} times)",
            did * CPUS.len() as u64,
            its.words
        );
        says(&words, times_in_all, did * CPUS.len() as u64, begin)
    })
}
/// So many runs of a case, half of them in each machine. Each does what it does on Linux.
fn very_often(name: &'static str, times_in_all: u64) {
    let half = times(times_in_all).div_ceil(2);
    // Its build is no part of what a test takes.
    LazyLock::force(&KERNEL);
    carrick_bare::alone(LIMIT, move || {
        let (case, linux) = already(name);
        let begin = Instant::now();
        for cpus in CPUS {
            one_after_another(cpus, case, (half, AT_ONCE), |output| {
                as_on_linux(&linux, output)
            });
        }
        let runs = half * CPUS.len() as u64;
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
/// A machine's whole life with so many runs of this case, so many at a time. Says how often a thread has gone to sleep there, or ended. The
/// first run that isn't right, or that hangs, ends the test, also while others go on beside it.
fn one_after_another(
    cpus: u32,
    case: &Case,
    (runs, at_once): (u64, u64),
    is_right: impl Fn(&Output) -> Result<(), String>,
) -> u64 {
    let machine = machine(cpus);
    let its = launch_case(case);
    let (tell, ended) = channel();
    let begins = |run: u64| {
        let spec = LaunchSpec {
            payload: its.payload.clone(),
            image: its.image.clone(),
            stdin: its.stdin.clone(),
            ..its
        };
        let running = machine.run(spec).expect("a launch");
        let tell = tell.clone();
        thread::spawn(move || tell.send((run, running.wait_with_output())));
        Instant::now()
    };
    // Those that run, and since when. The one with the smallest number is the oldest.
    let mut running: BTreeMap<u64, Instant> = BTreeMap::new();
    let mut begun = 0;
    loop {
        while begun < runs && running.len() < at_once as usize {
            running.insert(begun, begins(begun));
            begun += 1
        }
        let Some((oldest, since)) = running.first_key_value() else {
            break;
        };
        let limit = HANGS.time();
        let Ok((run, output)) = ended.recv_timeout(limit.saturating_sub(since.elapsed())) else {
            let says = machine.give_up(ANSWERS.time());
            panic!(
                "run {oldest} of {} on {cpus} CPUs hasn't ended for {limit:?}\n{says}",
                case.name
            )
        };
        if let Err(why) = is_right(&output.expect("it runs")) {
            panic!("run {run} of {} on {cpus} CPUs: {why}", case.name)
        }
        running.remove(&run);
        step()
    }
    let counts = machine.shutdown_counted(Duration::ZERO, ANSWERS.time());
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
    count(Count::Slept)
}
