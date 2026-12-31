//! Every case of slice 2 on carrick, in every form that a program can have: as process 1, as a child of it, and as a child
//! that has become the program. A case that is new on the list is here by itself.
//!
//! Some of them still ask for something that nobody has written. Those can't do what they do on Linux, so nobody compares them.
//! Once somebody writes what they lack, they are compared too. `UNFINISHED` in `src/programs.rs` names them.
//!
//! On our own arm64 CPU a few take too long, and `TOO_SLOW` in `src/soft_arm64.rs` names those.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick::{LaunchSpec, Machine, Running, Stdio, System};
use carrick_bare::{HangLimit, build_kernel};
use carrick_ladder::{
    gets_on::{GetsOn, Limits, Work},
    native::{compare_run, record_of},
    programs::{
        Case, Did, Form, ON_ONE, TargetArch, does_without, findings, named, slice_2, unfinished,
    },
    run::{ANSWERS, beside_the_code, digest, launch, launch_case_once, until, within},
    soft_arm64::too_slow_here,
};
use carrick_wire::Count;
use std::{
    fmt::Debug,
    io::{self, Write},
    sync::{
        LazyLock,
        mpsc::{Receiver, RecvTimeoutError, channel},
    },
    thread,
    time::{Duration, Instant},
};

/// It checks its own laws.
static KERNEL: LazyLock<Vec<u8>> = LazyLock::new(|| build_kernel("carrick-ladder", "kernel-test"));
/// Far longer than any of them does nothing that somebody could see.
const SILENT: HangLimit = HangLimit::secs(30);
/// Far longer than any of them takes, also on a very busy host. There `carries` does more than elsewhere (#5013).
const AT_ALL: HangLimit = HangLimit::secs(120);
/// Longer than if every one of them did nothing.
const LIMIT: HangLimit = HangLimit::secs(7_200);
/// How often somebody looks whether a program has asked for what isn't there.
const LOOKS: Duration = Duration::from_millis(20);

fn alone(limit: HangLimit, test: impl FnOnce() + Send + 'static) {
    LazyLock::force(&KERNEL);
    carrick_bare::alone(limit, test)
}

/// All of them, one after the other.
fn all_did(form: Form) -> Vec<(&'static str, Did)> {
    let (tell, all) = channel();
    alone(LIMIT, move || {
        let (begin, mut ran, mut longest) = (Instant::now(), 0, (Duration::ZERO, ""));
        for &case in slice_2(host()).filter(|case| !too_slow_here(case)) {
            let since = Instant::now();
            let did = does(&Case { form, ..case }).unwrap_or_else(Did::Otherwise);
            longest = longest.max((since.elapsed(), case.name));
            ran += 1;
            tell.send((case.name, did)).expect("somebody asks")
        }
        // So each log says how near they come to `AT_ALL`, also if all is well: this isn't `eprintln!`, which a test keeps.
        let (all, (time, name)) = (begin.elapsed(), longest);
        let said = format!("{form:?}: {ran} cases in {all:.1?}, and {name} took {time:.1?}");
        writeln!(io::stderr(), "{said}").expect("a log")
    });
    all.iter().collect()
}
fn host() -> TargetArch {
    TargetArch::host().expect("one of our two CPUs")
}
/// `rewrite` has 64 MiB, and it writes to all of them while its child still has the old pages. That's 128 MiB of its own, and with
/// what the kernel needs it takes 146 on KVM. `exitfork` never waits for its 2,000 children. Mostly few live at once, but if the
/// other CPU stands still, all may, and on KVM it needs up to 156 MiB then.
/// `last_memory` is there to need nearly all of its 64 MiB.
fn memory_for(case: &Case) -> u64 {
    match case.name {
        "rewrite" => 160 << 20,
        "exitfork" => 256 << 20,
        "last_memory" => 64 << 20,
        _ => 128 << 20,
    }
}
/// Each has a machine of its own. So one that breaks it, or never ends, takes nobody else along: that is an error, and says why.
fn does(case: &Case) -> Result<Did, String> {
    let kernel = System::from_kernel_file(KERNEL.clone());
    // In `init` and `kills` a child computes for ever, and there are no time slices yet. So on one CPU process 1 would never get a
    // turn again. `thousand` needs 84 MiB.
    let cpus = if ON_ONE.contains(&case.name) { 1 } else { 2 };
    let machine = Machine::builder(kernel)
        .cpus(cpus)
        .memory(beside_the_code(memory_for(case)));
    let machine = machine.start(AT_ALL.time()).map_err(says)?;
    let running = machine.run(launch_case_once(case)).map_err(says)?;
    let without = does_without(case, host());
    let hangs = thread::scope(|all| {
        let (over, ended) = channel();
        let (machine, program) = (&machine, &running);
        let watcher = all.spawn(move || watches(machine, program, &ended, without, Instant::now));
        let end = running.wait();
        drop(over);
        watcher.join().expect("it only looks")?;
        end.map_err(says)
    });
    hangs?;
    let output = running.wait_with_output().map_err(says)?;
    // Nothing is left of its programs, or the kernel doesn't halt with `DONE`, and then this fails.
    let counts = machine
        .shutdown_counted(Duration::ZERO, ANSWERS.time())
        .map_err(says)?;
    let unwritten = gaps(|what| counts.kernel[what as usize]);
    if unwritten > without {
        return Ok(Did::Unwritten);
    }
    if unwritten < without {
        let why =
            format!("only {unwritten} of its calls are unwritten, so `DOES_WITHOUT` is wrong");
        return Err(why);
    }
    let linux = record_of(&case.recorded_as(), host()).map_err(says)?;
    let did = digest(case, &output)?;
    compare_run(&linux, &linux.kernel, &did).map_err(says)?;
    Ok(Did::TheSame)
}
/// Calls that aren't written.
fn gaps(count: impl Fn(Count) -> u64) -> u64 {
    count(Count::UnknownCall)
}
fn says(why: impl Debug) -> String {
    format!("{why:?}")
}
/// Until it has `ended`. A program that asks for what isn't there may wait for ever, and nobody needs its answer, so this kills it.
/// If any other one doesn't end, that's an error, with what the CPUs did.
fn watches(
    machine: &Machine,
    program: &Running,
    ended: &Receiver<()>,
    without: u64,
    mut clock: impl FnMut() -> Instant,
) -> Result<(), String> {
    let limits = Limits {
        silent: SILENT.time(),
        at_all: AT_ALL.time(),
    };
    let mut gets_on = GetsOn::new(limits, clock(), Work::of(machine));
    let mut killed = false;
    while ended.recv_timeout(LOOKS) == Err(RecvTimeoutError::Timeout) {
        if let Some(stuck) = gets_on.looks(clock(), Work::of(machine)) {
            return Err(format!(
                "it still ran {stuck}\n{}",
                machine.give_up(ANSWERS.time())
            ));
        }
        if !killed && gaps(|what| machine.count_so_far(what)) > without {
            program.kill(ANSWERS.time()).map_err(says)?;
            killed = true
        }
    }
    Ok(())
}

/// On a very busy host `carries` can take longer than somebody waits for one that does nothing (#5087). Here the clock goes on by most
/// of that time whenever somebody looks, and each time the program has done something since. So it has all of its time, and then it's
/// over, because it calls for ever.
#[test]
fn whoever_gets_on_has_its_time() {
    alone(HangLimit::secs(120), || {
        let machine = Machine::builder(System::from_kernel_file(KERNEL.clone()));
        let machine = machine.start(AT_ALL.time()).expect("a machine");
        // It writes for ever, and nobody keeps it.
        let running = machine.run(LaunchSpec {
            stdout: Stdio::Null,
            ..launch(named("toy_endless"), &[])
        });
        let running = running.expect("a launch");
        let (mut now, mut seen) = (Instant::now(), Work::of(&machine));
        let clock = || {
            let more = until(&machine, within(AT_ALL.time()), || {
                Work::of(&machine) != seen
            });
            more.expect("it calls again and again");
            seen = Work::of(&machine);
            now += SILENT.time() * 3 / 4;
            now
        };
        let (_goes_on, ended) = channel();
        let end = watches(&machine, &running, &ended, u64::MAX, clock);
        let why = end.expect_err("it never ends");
        assert!(
            why.contains("and it makes calls all the time"),
            "it gets on, and nobody gives it its time: {why}"
        )
    })
}

/// Whatever has all that it asks for does what it does on real Linux, and `UNFINISHED` names the others. One test for each form
/// says both, because each run takes minutes, and our own arm64 CPU has them on three machines.
mod every_form_of_every_program {
    use super::*;

    fn all_as_on_linux(form: Form) {
        let listed = unfinished(host(), form).collect();
        let wrong = findings(&all_did(form), &listed);
        assert!(
            wrong.is_empty(),
            "{form:?}, not as on Linux:\n{}",
            wrong.join("\n")
        )
    }
    #[test]
    fn as_process_1() {
        all_as_on_linux(Form::First)
    }
    #[test]
    fn as_a_child() {
        all_as_on_linux(Form::Child)
    }
    #[test]
    fn after_an_exec() {
        all_as_on_linux(Form::Execed)
    }
}
