//! The programs of slices that aren't done, on carrick, each in the image that its record was taken in: `src/early.rs`.
//!
//! What runs as on Linux is in [`RUN_ALREADY`], whatever its slice, and has to stay so, without a call that carrick doesn't know. Of slice 3,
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
    early::{Image, RUN_ALREADY, SLICES},
    named,
    native::{Conversation, Linux, NativeRecord, RunDigest, compare_run, early_record_of},
    packed::ForCarrick,
    programs::{Case, Input, TargetArch},
    run::status,
};
use carrick_wire::Count;
use std::{
    io::Read,
    sync::{LazyLock, mpsc::channel},
    thread,
    time::Duration,
};

/// It checks its own laws.
static KERNEL: LazyLock<Vec<u8>> = LazyLock::new(|| build_kernel("carrick-ladder", "kernel-test"));
/// Far longer than any test takes.
const LIMIT: HangLimit = HangLimit::secs(300);
/// Far longer than one program takes.
const HANGS: Duration = Duration::from_secs(60);

/// A whole machine for this case: what it has said, and what the kernel has counted. Or what went wrong.
fn alone_in_a_machine(
    cpus: u32,
    image: &ForCarrick,
    case: &Case,
) -> Result<(Output, Counts), String> {
    let kernel = System::from_kernel_file(KERNEL.clone());
    let machine = Machine::builder(kernel).cpus(cpus).memory(256 << 20);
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
    let Ok(output) = ended.recv_timeout(HANGS) else {
        return Err(format!("it hasn't ended\n{}", machine.give_up()));
    };
    waits.join().expect("it has told us").expect("we listen");
    let mut output = output.expect("it runs");
    if let Some(talk) = talk {
        output.stdout.bytes = talk.join().expect("it listens").expect("a pipe");
    }
    let counts = machine.shutdown_counted(Duration::ZERO);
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
) -> Result<(), String> {
    let (output, counts) = alone_in_a_machine(cpus, image, case)?;
    let (out, err) = (&output.stdout.bytes, &output.stderr.bytes);
    let here = RunDigest::of(status(output.end), out, err);
    let same = compare_run(linux, &linux.kernel, &here);
    let missing = counts.kernel[Count::UnknownCall as usize];
    match (same, RUN_ALREADY.contains(&case.name)) {
        (Ok(()), true) if missing != 0 => Err(format!("{missing} calls that carrick doesn't know")),
        (Ok(()), true) if left(&counts) == [0; 3] => Ok(()),
        (Ok(()), true) => Err(format!("{:?} frames, pieces and stacks", left(&counts))),
        (Ok(()), false) => Err(String::from("it runs already")),
        (Err(why), known) if known || missing == 0 => {
            let [out, err] = [out, err].map(|said| String::from_utf8_lossy(said));
            Err(format!("not as on Linux: {why:?}\n{out}{err}"))
        }
        (Err(_), _) => Ok(()),
    }
}
/// Each of these in its image.
fn all_of(cases: impl FnOnce(TargetArch) -> Vec<&'static Case> + Send + 'static) {
    // A build that waits for another one isn't what the test is timed for.
    LazyLock::force(&KERNEL);
    carrick_bare::alone(LIMIT, move || {
        let arch = TargetArch::host().expect("one of our two CPUs");
        let mut wrong = Vec::new();
        let ours = cases(arch);
        for early in SLICES.iter() {
            let is_ours = |case: &&Case| ours.iter().any(|one| one.name == case.name);
            let its: Vec<_> = early.run(arch).filter(is_ours).collect();
            if its.is_empty() {
                continue;
            }
            let image = ForCarrick::new(early, arch).expect("its image");
            let now = Linux::taken(arch, early.image).expect("the runner's files are committed");
            for case in its {
                let linux = early_record_of(case, arch, &now).expect("its record");
                // Whatever isn't written yet is missing on one CPU as on two.
                let cpus = if RUN_ALREADY.contains(&case.name) {
                    &[1, 2][..]
                } else {
                    &[2]
                };
                for cpus in cpus {
                    if let Err(why) = looks_at(*cpus, &image, case, &linux) {
                        wrong.push(format!("{}: {why}", case.name))
                    }
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"))
    })
}

#[test]
fn cases_that_run_already() {
    all_of(|arch| named::asked(named::run_already(arch)))
}
#[test]
#[ignore = "it may ask a registry on the internet"]
fn programs_of_an_official_image() {
    all_of(|arch| named::run_in(arch, |image| matches!(image, Image::Official(_))))
}
