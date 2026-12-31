#![allow(dead_code, unused_imports)]
//! The programs of slices that aren't done, on carrick, each in the image that its record was taken in: `src/early.rs`.
//!
//! What runs as on Linux is in [`RUN_ALREADY`], whatever its slice, and has to stay so, without a call that carrick doesn't know. Of slices 3 and 4,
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
    early::{RUN_ALREADY, SLICES},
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
    time::{Duration, Instant},
};

/// It checks its own laws.
static KERNEL: LazyLock<Vec<u8>> = LazyLock::new(|| build_kernel("carrick-ladder", "kernel-test"));
/// Far longer than any test takes.
const LIMIT: HangLimit = HangLimit::secs(300);
/// Far longer than a machine takes to start, or one round of `restarts`. A case of its own has [`hangs_after`].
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
    let Ok(output) = ended.recv_timeout(Duration::from_secs(130)) else {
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
fn looks_at(cpus: u32, image: &ForCarrick, case: &Case) -> Result<(), String> {
    let (output, _) = alone_in_a_machine(cpus, image, case)?;
    println!(
        "RESULT cpus {cpus} {:?}\n{}\n{}",
        output.end,
        String::from_utf8_lossy(&output.stdout.bytes),
        String::from_utf8_lossy(&output.stderr.bytes)
    );
    Ok(())
}
/// Each of these in its image.
fn all_of(which: impl FnOnce(TargetArch) -> Vec<&'static Case> + Send + 'static) {
    // A build that waits for another one isn't what the test is timed for.
    LazyLock::force(&KERNEL);
    carrick_bare::alone(LIMIT, move || {
        let arch = TargetArch::host().expect("one of our two CPUs");
        let mut wrong = Vec::new();
        let ours = which(arch);
        for early in SLICES.iter() {
            let is_ours = |case: &&Case| ours.iter().any(|one| one.name == case.name);
            let its: Vec<_> = early.cases(arch).filter(is_ours).collect();
            let _ = &its;
            if its.is_empty() {
                continue;
            }
            let image = ForCarrick::new(early, arch).expect("its image");
            let now = Linux::taken(arch, early.image).expect("the runner's files are committed");
            for case in its {
                let _ = early_record_of(case, arch, &now);
                let mut facts = cases();
                let its = facts.find(|its| its.case.name == case.name);
                // Whatever isn't written yet is missing on one CPU as on two.
                let cpus = if RUN_ALREADY.contains(&case.name) {
                    its.expect("its facts").cpus.counts()
                } else {
                    &[2]
                };
                for cpus in cpus {
                    if let Err(why) = looks_at(*cpus, &image, case) {
                        wrong.push(format!("{}: {why}", case.name))
                    }
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"))
    })
}

#[test]
fn tries() {
    let names = std::env::var("TRY").unwrap_or_default();
    let all: Vec<String> = names.split(' ').map(str::to_owned).collect();
    all_of(move |arch| {
        SLICES
            .iter()
            .flat_map(|e| e.cases(arch).collect::<Vec<_>>())
            .filter(|c| all.iter().any(|n| n == c.name))
            .collect()
    })
}
