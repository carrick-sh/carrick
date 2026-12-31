//! The embedder asks a program to end, or to stop what it's doing, and the program decides: `Running::ask`.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick::{Ask, LaunchSpec, Machine, Running, Stdin, Stdio, System};
use carrick_bare::{HangLimit, alone, build_kernel};
use carrick_ladder::{
    native::RecordStatus,
    programs,
    run::{ANSWERS, launch, status, watched},
};
use std::{
    io::{BufRead, BufReader, PipeReader, PipeWriter, Write},
    sync::LazyLock,
};

/// Far longer than any test takes.
const LIMIT: HangLimit = HangLimit::secs(60);

/// Each test builds it before its time begins.
static KERNEL: LazyLock<Vec<u8>> = LazyLock::new(|| build_kernel("carrick-ladder", "kernel-test"));

fn machine() -> Machine {
    let kernel = System::from_kernel_file(KERNEL.clone());
    let machine = Machine::builder(kernel).cpus(2).memory(128 << 20);
    watched(machine.start(LIMIT.time() / 2).expect("a machine"))
}
/// `programs/asked.rs` with this argument, and what it prints.
fn asked(machine: &Machine, part: &'static str) -> (Running, PipeWriter, BufReader<PipeReader>) {
    let spec = LaunchSpec {
        stdin: Stdin::Piped,
        stdout: Stdio::Piped,
        ..launch(programs::named("asked"), &[part])
    };
    let mut running = machine.run(spec).expect("a launch");
    let says = running.take_stdout().expect("nobody has it yet");
    let input = running.take_stdin().expect("nobody has it yet");
    (running, input, BufReader::new(says))
}
/// The next lines are these.
#[track_caller]
fn says(program: &mut BufReader<PipeReader>, wanted: &[&str]) {
    for wanted in wanted {
        let mut line = String::new();
        program.read_line(&mut line).expect("a pipe");
        assert_eq!(line.trim_end(), *wanted, "what the program says next")
    }
}
#[track_caller]
fn ends_well(running: &Running) {
    let end = running.wait().expect("it ends");
    assert_eq!(status(end), RecordStatus::Exited(0), "how it ended")
}
/// Nobody whom a program could name has sent it: `programs/asked.rs` says how Linux was asked.
const fn heard(signal: &'static str) -> [&'static str; 5] {
    [
        "  handlers have heard 1",
        signal,
        "      code 0",
        "      from 0",
        "      user 0",
    ]
}
/// Two of them run, and only the one that is asked hears of it.
#[test]
fn a_program_is_asked() {
    LazyLock::force(&KERNEL);
    alone(LIMIT, || {
        let machine = machine();
        let (first, first_input, mut first_says) = asked(&machine, "outside");
        says(&mut first_says, &["ready"]);
        let (second, second_input, mut second_says) = asked(&machine, "outside");
        says(&mut second_says, &["ready"]);
        for (running, mut input, program, signals) in [
            (
                &second,
                second_input,
                &mut second_says,
                [
                    (Ask::Interrupt, "    signal 2"),
                    (Ask::Finish, "    signal 15"),
                ],
            ),
            (
                &first,
                first_input,
                &mut first_says,
                [
                    (Ask::Finish, "    signal 15"),
                    (Ask::Interrupt, "    signal 2"),
                ],
            ),
        ] {
            let [(one, its), (other, the_others)] = signals;
            // The kernel has told it when this comes back. So it's there before the byte is.
            running
                .ask(one, ANSWERS.time())
                .expect("the kernel hears it");
            input.write_all(b"x").expect("it reads");
            says(program, &["  read 1"]);
            says(program, &heard(its));
            says(program, &["once more"]);
            running
                .ask(other, ANSWERS.time())
                .expect("the kernel hears it");
            says(program, &["  rt_sigsuspend -4"]);
            says(program, &heard(the_others));
            says(program, &["done"]);
            ends_well(running);
        }
        // It's over, so nothing happens.
        first
            .ask(Ask::Finish, ANSWERS.time())
            .expect("it's over already");
        machine
            .shutdown(LIMIT.time(), ANSWERS.time())
            .expect("it stops");
        first
            .ask(Ask::Finish, ANSWERS.time())
            .expect("it's over already")
    })
}
/// pid_namespaces(7): process 1 gets only signals for which it has a handler. So it has to be killed, as with `docker stop`.
#[test]
fn a_program_without_a_handler_goes_on() {
    LazyLock::force(&KERNEL);
    alone(LIMIT, || {
        let machine = machine();
        let (running, input, mut program) = asked(&machine, "deaf");
        says(&mut program, &["ready"]);
        for ask in [Ask::Interrupt, Ask::Finish] {
            // The kernel has carried it out when this comes back.
            running
                .ask(ask, ANSWERS.time())
                .expect("the kernel hears it")
        }
        drop(input);
        says(&mut program, &["  read 0", "it goes on"]);
        ends_well(&running)
    })
}
