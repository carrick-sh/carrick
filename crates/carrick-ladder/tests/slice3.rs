//! The programs of slices that aren't done, on carrick, each in the image that its record was taken in: `src/early.rs`.
//!
//! What runs as on Linux is in [`RUN_ALREADY`], whatever its slice, and has to stay so, without a call that carrick doesn't know. Of slices 3 to 5,
//! everything else runs here too, and has to differ, and only because carrick was asked for
//! something that nobody has written yet. So whoever writes that moves the case, and a case that differs for another reason is a
//! mistake of ours.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick::{Counts, Machine, Output, Stdio, System};
use carrick_bare::{HangLimit, build_kernel};
use carrick_ladder::{
    early::{Image, RUN_ALREADY, RunsOn, SLICES, hangs_after, verdict},
    facts::cases,
    named,
    native::{Conversation, Linux, NativeRecord, RunDigest, compare_run, early_record_of},
    packed::ForCarrick,
    programs::{Case, Input, TargetArch},
    run::{ANSWERS, gives_up, status},
};
use carrick_wire::Count;
use std::{
    io::Read,
    sync::{LazyLock, mpsc::channel},
    thread,
    time::{Duration, Instant, SystemTime},
};

/// It checks its own laws.
static KERNEL: LazyLock<Vec<u8>> = LazyLock::new(|| build_kernel("carrick-ladder", "kernel-test"));
/// Far longer than any test takes.
const LIMIT: HangLimit = HangLimit::secs(300);
/// Far longer than a machine takes to start, or one round of `restarts`. A case of its own has [`hangs_after`].
const HANGS: Duration = Duration::from_secs(60);

/// The wall clock that the machine follows.
#[derive(Clone, Copy)]
enum HostClock {
    AsItIs,
    /// It gains 5 ms a second, as if somebody corrected it all the time. So the machine leads a correction in every other second, and a program's
    /// steady clock hears nothing of it.
    Gains,
}
/// A whole machine for this case: what it has said, and what the kernel has counted. Or what went wrong.
fn alone_in_a_machine(
    cpus: u32,
    image: &ForCarrick,
    case: &Case,
    clock: HostClock,
) -> Result<(Output, Counts), String> {
    let kernel = System::from_kernel_file(KERNEL.clone());
    let mut machine = Machine::builder(kernel).cpus(cpus).memory(256 << 20);
    if let HostClock::Gains = clock {
        let (begins, since) = (SystemTime::now(), Instant::now());
        machine = machine.wall_clock(move || begins + since.elapsed().mul_f64(1.005))
    }
    let machine = machine.start(HANGS).expect("a machine");
    let mut launch = image.launch(case);
    if case.input == Input::Letters {
        launch.stdout = Stdio::Piped;
    }
    let running = machine.run(launch);
    let mut running = running.map_err(|why| format!("it doesn't start: {why:?}"))?;
    // It hears what somebody says who reads what it says itself.
    let talk = running.take_stdin().map(|hears| {
        let says = running.take_stdout().expect("a pipe too");
        let mut talk = Conversation::new(says, hears);
        thread::spawn(move || {
            let mut said = Vec::new();
            talk.read_to_end(&mut said).map(|_| said)
        })
    });
    let (tell, ended) = channel();
    let waits = thread::spawn(move || tell.send(running.wait_with_output()));
    let Ok(output) = ended.recv_timeout(hangs_after(case, RunsOn::HERE)) else {
        return Err(format!(
            "it hasn't ended\n{}",
            machine.give_up(ANSWERS.time())
        ));
    };
    waits.join().expect("it has told us").expect("we listen");
    let mut output = output.map_err(|why| gives_up(&why))?;
    if let Some(talk) = talk {
        output.stdout.bytes = talk.join().expect("it listens").expect("a pipe");
    }
    let counts = machine.shutdown_counted(Duration::ZERO, ANSWERS.time());
    Ok((output, counts.expect("every CPU halts")))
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
/// What is wrong with this case, if anything is.
fn looks_at(
    cpus: u32,
    image: &ForCarrick,
    case: &Case,
    linux: &NativeRecord,
    clock: HostClock,
) -> Result<(), String> {
    let (output, counts) = alone_in_a_machine(cpus, image, case, clock)?;
    let (out, err) = (&output.stdout.bytes, &output.stderr.bytes);
    let here = RunDigest::of(status(output.end), out, err);
    let same = compare_run(linux, &linux.kernel, &here);
    let same = same.map_err(|why| {
        let [out, err] = [out, err].map(|said| String::from_utf8_lossy(said));
        format!("not as on Linux: {why:?}\n{out}{err}")
    });
    let missing = counts.kernel[Count::UnknownCall as usize];
    verdict(
        RUN_ALREADY.contains(&case.name),
        same,
        missing,
        left(&counts),
    )
}
/// Each of these in its image.
fn all_of(clock: HostClock, which: impl FnOnce(TargetArch) -> Vec<&'static Case> + Send + 'static) {
    // A build that waits for another one isn't what the test is timed for.
    LazyLock::force(&KERNEL);
    carrick_bare::alone(LIMIT, move || {
        let arch = TargetArch::host().expect("one of our two CPUs");
        let stops_at_first = named::plants_one();
        let until = Instant::now() + LIMIT.time().saturating_sub(HANGS);
        let mut wrong: Vec<(&'static str, String)> = Vec::new();
        let ours = which(arch);
        'slices: for early in SLICES.iter() {
            let is_ours = |case: &&Case| ours.iter().any(|one| one.name == case.name);
            let its: Vec<_> = early.run(arch).filter(is_ours).collect();
            if its.is_empty() {
                continue;
            }
            let image = ForCarrick::new(early, arch).expect("its image");
            let now = Linux::taken(arch, early.image).expect("the runner's files are committed");
            for case in its {
                let linux = early_record_of(case, arch, &now).expect("its record");
                let mut facts = cases();
                let its = facts.find(|its| its.case.name == case.name);
                // Whatever isn't written yet is missing on one CPU as on two.
                let cpus = if RUN_ALREADY.contains(&case.name) {
                    its.expect("its facts").cpus.counts()
                } else {
                    &[2]
                };
                for cpus in cpus {
                    if let Err(why) = looks_at(*cpus, &image, case, &linux, clock) {
                        println!("{}: {why}", case.name);
                        wrong.push((case.name, why));
                        if stops_at_first || Instant::now() >= until {
                            break 'slices;
                        }
                        break;
                    }
                }
            }
        }
        if stops_at_first {
            if let Some((name, why)) = wrong.first() {
                panic!("{name}: {why}");
            }
        } else if let Some(summary) = named::wrong_cases(&wrong) {
            panic!("{summary}");
        }
    })
}

#[test]
fn cases_that_run_already_a_e() {
    all_of(HostClock::AsItIs, |arch| {
        named::asked(named::run_already_a_e(arch))
    })
}
#[test]
fn cases_that_run_already_f_m() {
    all_of(HostClock::AsItIs, |arch| {
        named::asked(named::run_already_f_m(arch))
    })
}
#[test]
fn cases_that_run_already_n_r() {
    all_of(HostClock::AsItIs, |arch| {
        named::asked(named::run_already_n_r(arch))
    })
}
#[test]
fn cases_that_run_already_s() {
    all_of(HostClock::AsItIs, |arch| {
        named::asked(named::run_already_s(arch))
    })
}
#[test]
fn cases_that_run_already_t_z() {
    all_of(HostClock::AsItIs, |arch| {
        named::asked(named::run_already_t_z(arch))
    })
}
/// A sleep until a time of the wall clock ends when that clock shows it. While the host's clock is corrected that is sooner or later than by a
/// steady one, and whoever measures it by that one takes it for a sleep that was too short (#5744).
#[test]
fn a_sleep_by_the_wall_clock_goes_by_that_one() {
    all_of(HostClock::Gains, |arch| {
        let all = named::run_already(arch).into_iter();
        all.filter(|case| case.name == "stopmatrix-clocks")
            .collect()
    })
}
/// `restarts` so many times, one after the other in one machine, on each number of CPUs. Its threads add to the numbers of their CPUs
/// without a lock, and one addition that is missing or too much in any round is a sequence that wasn't left as it should.
fn restarts_is_right(rounds: u32) {
    const EACH: [u32; 2] = [2, 4];
    LazyLock::force(&KERNEL);
    let arch = TargetArch::host().expect("one of our two CPUs");
    let its = |one: &&Case| one.name == "restarts";
    for cpus in EACH {
        // So long for each round, and not for all of them, so whoever hangs is noticed as soon in many rounds as in few.
        let limit = HangLimit::secs(60 + 3 * u64::from(rounds));
        carrick_bare::alone(limit, move || {
            let early = SLICES
                .iter()
                .find(|early| early.run(arch).any(|one| its(&one)));
            let early = early.expect("it's on a list");
            let case = early.run(arch).find(its).expect("it's on this one");
            let image = ForCarrick::new(early, arch).expect("its image");
            let now = Linux::taken(arch, early.image).expect("the runner's files are committed");
            let linux = early_record_of(case, arch, &now).expect("its record");
            let kernel = System::from_kernel_file(KERNEL.clone());
            let machine = Machine::builder(kernel).cpus(cpus).memory(256 << 20);
            let machine = machine.start(HANGS).expect("a machine");
            let begin = Instant::now();
            for round in 1..=rounds {
                let running = machine.run(image.launch(case)).expect("it starts");
                let (tell, ended) = channel();
                let waits = thread::spawn(move || tell.send(running.wait_with_output()));
                let Ok(output) = ended.recv_timeout(HANGS) else {
                    panic!(
                        "round {round} on {cpus} CPUs hasn't ended\n{}",
                        machine.give_up(ANSWERS.time())
                    )
                };
                waits.join().expect("it has told us").expect("we listen");
                let output = output.expect("it runs");
                let here = RunDigest::of(
                    status(output.end),
                    &output.stdout.bytes,
                    &output.stderr.bytes,
                );
                if let Err(why) = compare_run(&linux, &linux.kernel, &here) {
                    panic!("round {round} on {cpus} CPUs: not as on Linux: {why:?}")
                }
            }
            println!(
                "{rounds} of {rounds} rounds on {cpus} CPUs are as on Linux, in {:.1?}",
                begin.elapsed()
            );
            let counts = machine.shutdown_counted(Duration::ZERO, ANSWERS.time());
            assert_eq!(
                left(&counts.expect("every CPU halts")),
                [0; 3],
                "what is left"
            )
        })
    }
}
/// `docs/design/SLICE4.md`, 4.13, wants a thousand rounds on each backend. A pull request takes fifty,
/// split across three tests (17 + 17 + 16) so each `soft-arm64` part stays well under 60% of its limit (#5935).
const RESTARTS_PARTS: [u32; 3] = [17, 17, 16];

/// No mistake: `cases_that_run_already` has the same program, and these are only more rounds of it.
#[test]
fn restarts_is_right_first_17() {
    restarts_is_right(RESTARTS_PARTS[0])
}
/// No mistake: as above.
#[test]
fn restarts_is_right_second_17() {
    restarts_is_right(RESTARTS_PARTS[1])
}
/// No mistake: as above.
#[test]
fn restarts_is_right_third_16() {
    restarts_is_right(RESTARTS_PARTS[2])
}
/// No mistake: checks that the split parts still add up to fifty rounds (#5935).
#[test]
fn restarts_parts_add_up_to_fifty() {
    assert_eq!(RESTARTS_PARTS.iter().sum::<u32>(), 50);
}
/// The whole one.
///
/// No mistake: as above.
#[test]
#[ignore = "it takes minutes, and is wanted once on each backend"]
fn restarts_is_right_a_thousand_times() {
    restarts_is_right(1_000)
}
#[test]
#[ignore = "it may ask a registry on the internet"]
fn programs_of_an_official_image() {
    all_of(HostClock::AsItIs, |arch| {
        named::run_in(arch, |image| matches!(image, Image::Official(_)))
    })
}
