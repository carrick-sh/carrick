//! The programs of slice 4 as container B, while container A ends beside them: `docs/design/SLICE4.md`, 4.16.
//!
//! A is `thread_ends waits`: one of its threads computes, one sleeps for an hour at most, one reads the input, and process 1 sleeps too.
//! B is a case of slice 4 that carrick already runs, as its facts say. Each has a machine of its own.
//!
//! **What is promised:** A is told to end only after B has loaded. Then A ends as it should, B does what it does on Linux when it's
//! alone, nobody asks for a call that isn't written, and the check at the machine's end finds nothing that either has left.
//!
//! **What isn't:** that B is still there when A ends. Many of these programs are over in a millisecond, and nothing holds them, neither
//! here nor in the kernel. The test only says in how many runs the host had heard nothing of B's end when it heard of A's. That proves
//! nothing: it hears of B's end only after it has read all that B wrote, so B may have been over long before. Beside
//! `another_container_ends_and_leaves_nothing` in `tests/children.rs` there surely is one, because it sleeps until A has gone.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick::{Counts, LaunchSpec, Machine, Running, Stdin, Stdio, System};
use carrick_bare::{HangLimit, build_kernel, step};
use carrick_ladder::{
    early::{Early, Image, SLICES},
    facts::{self, Cpus, Facts, Stumbles},
    native::{Linux, NativeRecord, RunDigest, compare_run, early_record_of},
    packed::ForCarrick,
    part::Part,
    programs::{Case, TargetArch},
    run::{ANSWERS, launch_case, status},
};
use carrick_wire::{Count, How};
use std::{
    io::{self, BufRead, BufReader, Write},
    sync::{LazyLock, mpsc::channel},
    thread,
    time::Duration,
};

/// It checks its own laws.
static KERNEL: LazyLock<Vec<u8>> = LazyLock::new(|| build_kernel("carrick-ladder", "kernel-test"));
/// The slice that this is about.
const SLICE: u8 = 4;
/// So many tests share the cases, each with a limit of its own. The machines that try our own arm64 CPU share the tests.
const TESTS: usize = 4;
/// Far longer than one of the tests takes, in a pull request and at night.
const LIMIT: HangLimit = HangLimit::secs(120);
const LIMIT_AT_NIGHT: HangLimit = HangLimit::secs(600);
/// Far longer than one program takes.
const HANGS: HangLimit = HangLimit::secs(60);
const HANGS_ON: &str = "hasn't ended";

/// How much of it a run takes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Much {
    /// Each case once, on one CPU or on two by turns, without those of which a run takes seconds.
    Some,
    /// Each case on one CPU and on two.
    All,
}
impl Much {
    /// How many CPUs the machines have in which this case runs. It's the `n`th of its test.
    fn cpus(self, n: usize, its: &Facts) -> &'static [u32] {
        match (self, its.cpus) {
            (Much::Some, _) if matches!(its.stumbles, Stumbles::AtNight(_)) => &[],
            (_, Cpus::One(_)) => &[1],
            (_, Cpus::Two(_)) => &[2],
            (Much::All, Cpus::Any) => &[1, 2],
            (Much::Some, Cpus::Any) => [&[1], &[2]][n % 2],
        }
    }
}

#[test]
fn some_of_the_first_quarter() {
    quarter(1, Much::Some)
}
/// No mistake: the first quarter has it, and this is the same with other programs.
#[test]
fn some_of_the_second_quarter() {
    quarter(2, Much::Some)
}
/// No mistake: the first quarter has it, and this is the same with other programs.
#[test]
fn some_of_the_third_quarter() {
    quarter(3, Much::Some)
}
/// No mistake: the first quarter has it, and this is the same with other programs.
#[test]
fn some_of_the_last_quarter() {
    quarter(4, Much::Some)
}
/// No mistake: it is the short one with more runs.
#[test]
#[ignore = "it takes long, so it runs each night"]
fn all_of_the_first_quarter() {
    quarter(1, Much::All)
}
/// No mistake: it is the short one with more runs.
#[test]
#[ignore = "it takes long, so it runs each night"]
fn all_of_the_second_quarter() {
    quarter(2, Much::All)
}
/// No mistake: it is the short one with more runs.
#[test]
#[ignore = "it takes long, so it runs each night"]
fn all_of_the_third_quarter() {
    quarter(3, Much::All)
}
/// No mistake: it is the short one with more runs.
#[test]
#[ignore = "it takes long, so it runs each night"]
fn all_of_the_last_quarter() {
    quarter(4, Much::All)
}

fn quarter(this: usize, much: Much) {
    // A build that waits for another one isn't what the test is timed for.
    LazyLock::force(&KERNEL);
    let limit = match much {
        Much::Some => LIMIT,
        Much::All => LIMIT_AT_NIGHT,
    };
    carrick_bare::alone(limit, move || {
        let arch = TargetArch::host().expect("one of our two CPUs");
        let is_ours = |early: &&Early| early.slice == SLICE && early.image == Image::Small;
        let early = SLICES.iter().find(is_ours).expect("slice 4 has cases");
        let image = ForCarrick::new(early, arch).expect("its image");
        let now = Linux::taken(arch, early.image).expect("the runner's files are committed");
        let part = Part::OneOf { this, of: TESTS };
        let cases = part.of(early.run(arch));
        assert!(!cases.is_empty(), "a test without a case");
        let (mut runs, mut a_was_first, mut wrong) = (0, 0, Vec::new());
        for (n, case) in cases.into_iter().enumerate() {
            let its = facts::cases().find(|its| its.case == *case);
            let linux = early_record_of(case, arch, &now).expect("its record");
            for &cpus in much.cpus(n, its.expect("each case has facts")) {
                step();
                runs += 1;
                match beside_one_that_ends(cpus, &image, case, &linux) {
                    Ok(it_was) => a_was_first += u32::from(it_was),
                    Err(why) => wrong.push(format!("{} on {cpus} CPUs: {why}", case.name)),
                }
                // Each one that hangs takes as long as half of the test may. After the first, there's no time to wait for others.
                assert!(
                    !wrong.iter().any(|why| why.contains(HANGS_ON)),
                    "{}",
                    wrong.join("\n")
                );
            }
        }
        // Not with `eprintln!`: of a test that passes, nobody would see that.
        writeln!(
            io::stderr(),
            "\n{TESTS} parts, and in part {this}: {runs} runs, and in {a_was_first} of them the host heard of A's end before B's"
        )
        .expect("our own stderr");
        assert!(wrong.is_empty(), "{}", wrong.join("\n"))
    })
}
/// Whether the host heard of A's end before B's, or what is wrong. B may have been over by then all the same.
fn beside_one_that_ends(
    cpus: u32,
    image: &ForCarrick,
    case: &Case,
    linux: &NativeRecord,
) -> Result<bool, String> {
    let kernel = System::from_kernel_file(KERNEL.clone());
    let machine = Machine::builder(kernel).cpus(cpus).memory(256 << 20);
    let machine = machine.start(HANGS.time()).expect("a machine");
    let mut a = all_are_there(&machine);
    let b = machine.run(image.launch(case));
    let b = b.map_err(|why| format!("it doesn't start: {why:?}"))?;
    b.loaded()
        .map_err(|why| format!("it doesn't load: {why:?}"))?;

    // From here on A ends, whatever B does.
    drop(a.take_stdin());
    let (tell, ended) = channel();
    let tells = tell.clone();
    let waits = [
        thread::spawn(move || tell.send(Heard::A(a.wait()))),
        thread::spawn(move || tells.send(Heard::B(b.wait_with_output()))),
    ];
    let (mut end_of_a, mut output, mut a_was_first) = (None, None, false);
    while end_of_a.is_none() || output.is_none() {
        match ended.recv_timeout(HANGS.time()) {
            Ok(Heard::A(end)) => {
                end_of_a = Some(end.expect("it runs"));
                a_was_first = output.is_none()
            }
            Ok(Heard::B(all)) => output = Some(all.expect("it runs")),
            Err(_) => {
                let who = if end_of_a.is_none() { "A" } else { "B" };
                return Err(format!(
                    "{who} {HANGS_ON}\n{}",
                    machine.give_up(ANSWERS.time())
                ));
            }
        }
    }
    for waits in waits {
        waits.join().expect("it has told us").expect("we listen")
    }
    let (end_of_a, output) = (end_of_a.expect("above"), output.expect("above"));
    if (end_of_a.how, end_of_a.code) != (How::Exited, 7) {
        return Err(format!("A ends with {end_of_a:?}"));
    }
    let (out, err) = (&output.stdout.bytes, &output.stderr.bytes);
    let here = RunDigest::of(status(output.end), out, err);
    compare_run(linux, &linux.kernel, &here).map_err(|why| {
        let [out, err] = [out, err].map(|said| String::from_utf8_lossy(said));
        format!("not as on Linux: {why:?}\n{out}{err}")
    })?;
    let counts = machine.shutdown_counted(Duration::ZERO, ANSWERS.time());
    nothing_is_left(&counts.map_err(|why| format!("the machine ends with {why:?}"))?)?;
    Ok(a_was_first)
}
enum Heard {
    A(Result<carrick_wire::End, carrick::Error>),
    B(Result<carrick::Output, carrick::Error>),
}
/// Container A, whose threads are where they should be. It ends when its input does.
fn all_are_there(machine: &Machine) -> Running {
    let case = Case {
        args: &["waits", "0"],
        brings: &["thread_ends"],
        ..Case::plain("thread_ends")
    };
    let mut a = machine
        .run(LaunchSpec {
            stdin: Stdin::Piped,
            stdout: Stdio::Piped,
            ..launch_case(&case)
        })
        .expect("a launch");
    let mut said = String::new();
    let out = a.take_stdout().expect("a pipe");
    BufReader::new(out).read_line(&mut said).expect("a pipe");
    assert_eq!(said, "all are there: 4\n");
    a
}
/// The machine has looked at everybody who waits, and stops if a law doesn't hold. This is the rest: no call that nobody has written, and
/// as many frames, pieces of the heap and stacks are back as were out.
fn nothing_is_left(counts: &Counts) -> Result<(), String> {
    let count = |what: Count| counts.kernel[what as usize];
    let unknown = count(Count::UnknownCall);
    if unknown != 0 {
        return Err(format!("{unknown} calls that carrick doesn't know"));
    }
    let left = [
        (Count::FrameOut, Count::FrameBack),
        (Count::PieceOut, Count::PieceBack),
        (Count::StackOut, Count::StackBack),
    ]
    .map(|(out, back)| count(out) - count(back));
    if left != [0; 3] {
        return Err(format!("{left:?} frames, pieces and stacks are left"));
    }
    Ok(())
}
