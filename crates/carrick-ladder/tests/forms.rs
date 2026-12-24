//! Every case of slice 2 on carrick, in every form that a program can have: as process 1, and as a child of it. A case that is
//! new on the list is here by itself.
//!
//! Some of them still ask for calls that nobody has written. Those can't do what they do on Linux, so nobody compares them. Once
//! somebody writes what they lack, they are compared too.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick::{Machine, System};
use carrick_bare::build_kernel;
use carrick_ladder::{
    native::{compare_run, record_of},
    programs::{Case, Form, TargetArch, slice_2},
    run::{digest, launch_case},
};
use carrick_wire::Count;
use std::{
    sync::{
        LazyLock, OnceLock,
        mpsc::{RecvTimeoutError, channel},
    },
    thread,
    time::Duration,
};

/// It checks its own laws.
static KERNEL: LazyLock<Vec<u8>> = LazyLock::new(|| build_kernel("carrick-ladder", "kernel-test"));
/// Far longer than all of them take together.
const LIMIT: Duration = Duration::from_secs(300);
/// How often somebody looks whether a program has asked for what isn't there.
const LOOKS: Duration = Duration::from_millis(20);

/// Cases that ask for nothing that is missing, in either form. Whoever writes a call that makes others so adds them, and then
/// they stay so.
const WHOLE: [&str; 11] = [
    "first_child",
    "first_child-child",
    "kills-fault",
    "init",
    "subshell",
    "inherits",
    "thousand",
    "forks",
    "pingpong",
    "null",
    "descriptors",
];

/// What became of a case.
enum Did {
    /// The same as on real Linux.
    TheSame,
    /// Something else, though nothing that it asked for is missing.
    Otherwise(String),
    /// It has made so many calls that nobody has written, or cases of calls.
    Unwritten(u64),
}
/// All of them, each once, however many tests ask.
fn all_did(form: Form) -> &'static [(&'static str, Did)] {
    static AS_PROCESS_1: OnceLock<Vec<(&str, Did)>> = OnceLock::new();
    static AS_A_CHILD: OnceLock<Vec<(&str, Did)>> = OnceLock::new();
    let did = match form {
        Form::First => &AS_PROCESS_1,
        Form::Child => &AS_A_CHILD,
    };
    did.get_or_init(|| {
        let (tell, all) = channel();
        carrick_bare::alone(LIMIT, move || {
            for &case in slice_2(host()) {
                let did = does(&Case { form, ..case });
                tell.send((case.name, did)).expect("somebody asks")
            }
        });
        all.iter().collect()
    })
}
fn host() -> TargetArch {
    TargetArch::host().expect("one of our two CPUs")
}
/// Each has a machine of its own, so that one that breaks it takes nobody else along.
fn does(case: &Case) -> Did {
    let kernel = System::from_kernel_file(KERNEL.clone());
    // `thousand` needs 84 MiB.
    let machine = Machine::builder(kernel).cpus(2).memory(128 << 20);
    let machine = machine.start(LIMIT).expect("a machine");
    let running = machine.run(launch_case(case)).expect("a launch");
    thread::scope(|all| {
        let (over, ended) = channel::<()>();
        let (machine, program) = (&machine, &running);
        all.spawn(move || {
            while ended.recv_timeout(LOOKS) == Err(RecvTimeoutError::Timeout) {
                // It may wait for ever, because it hasn't got what it asked for.
                if machine.count_so_far(Count::UnknownCall) > 0 {
                    return program.kill().expect("the kernel is there");
                }
            }
        });
        let end = running.wait();
        drop(over);
        end.expect("it runs")
    });
    let output = running.wait_with_output().expect("it has run");
    // Nothing is left of its programs, or the kernel doesn't halt with `DONE`, and then this fails.
    let counts = machine.shutdown_counted(Duration::ZERO);
    let counts = counts.unwrap_or_else(|why| panic!("{}: {why:?}", case.name));
    match counts.kernel[Count::UnknownCall as usize] {
        0 => {}
        unwritten => return Did::Unwritten(unwritten),
    }
    let linux = record_of(&case.recorded_as(), host()).expect("its record");
    let compare = |did| {
        let same = compare_run(&linux, &linux.kernel, &did);
        same.map_err(|why| format!("{why:?}"))
    };
    match digest(case, &output).and_then(compare) {
        Ok(()) => Did::TheSame,
        Err(how) => Did::Otherwise(how),
    }
}

/// Whatever has all that it asks for does what it does on real Linux.
mod every_form_of_every_program {
    use super::*;

    fn all_as_on_linux(form: Form) {
        let (mut same, mut wrong) = (0, Vec::new());
        for (name, did) in all_did(form) {
            match did {
                Did::TheSame => same += 1,
                Did::Otherwise(how) => wrong.push(format!("{name}: {how}")),
                Did::Unwritten(_) => {}
            }
        }
        assert!(wrong.is_empty(), "not as on Linux: {wrong:#?}");
        let least = WHOLE.len();
        assert!(same >= least, "{same} are as on Linux, and {least} were");
    }
    #[test]
    fn as_process_1() {
        all_as_on_linux(Form::First)
    }
    #[test]
    fn as_a_child() {
        all_as_on_linux(Form::Child)
    }
}
/// Those that had all that they ask for still have it. For the others it says how much is missing.
#[test]
fn no_unwritten_case() {
    let mut again = Vec::new();
    for form in [Form::First, Form::Child] {
        for (name, did) in all_did(form) {
            if let Did::Unwritten(calls) = did {
                eprintln!("{name}, {form:?}: {calls} unwritten calls");
                if WHOLE.contains(name) {
                    again.push((name, form, calls))
                }
            }
        }
    }
    assert!(again.is_empty(), "unwritten calls again: {again:?}");
    let known = |name: &&str| slice_2(host()).any(|case| case.name == *name);
    assert!(WHOLE.iter().all(known), "one of them isn't on the list");
}
