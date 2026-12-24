//! Every case of slice 2 on carrick, in every form that a program can have: as process 1, as a child of it, and as a
//! child that has become the program. A case that is new on the list is here by itself.
//!
//! Some of them still ask for something that nobody has written. Those can't do what they do on Linux. What they do instead is in
//! a file of its own in `differs`, to the line, and with the reason. So nothing else that goes wrong hides behind that.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick::{Machine, Running, System};
use carrick_bare::build_kernel;
use carrick_ladder::{
    differs,
    native::{compare_run, record_of},
    programs::{Case, Form, TargetArch, slice_2},
    run::{digest, launch_case},
};
use carrick_wire::Count;
use std::{
    collections::BTreeSet,
    fmt::Debug,
    sync::{
        LazyLock, OnceLock,
        mpsc::{RecvTimeoutError, channel},
    },
    thread,
    time::Duration,
};

/// It checks its own laws.
static KERNEL: LazyLock<Vec<u8>> = LazyLock::new(|| build_kernel("carrick-ladder", "kernel-test"));
/// Far longer than any of them takes.
const HANGS: Duration = Duration::from_secs(20);
/// Longer than if every one of them hung.
const LIMIT: Duration = Duration::from_secs(3_600);
/// What became of a case.
enum Did {
    /// The same as on real Linux.
    TheSame,
    /// Something else, though nothing that it asked for is missing. Or it has broken its machine, or never ended.
    Otherwise(String),
    /// It has asked for something that nobody has written. Here is all that it and real Linux have said: [`differs`].
    Unwritten(String),
}
/// All of them, each once, however many tests ask.
fn all_did(form: Form) -> &'static [(Case, Did)] {
    static AS_PROCESS_1: OnceLock<Vec<(Case, Did)>> = OnceLock::new();
    static AS_A_CHILD: OnceLock<Vec<(Case, Did)>> = OnceLock::new();
    static AFTER_AN_EXEC: OnceLock<Vec<(Case, Did)>> = OnceLock::new();
    let did = match form {
        Form::First => &AS_PROCESS_1,
        Form::Child => &AS_A_CHILD,
        Form::Execed => &AFTER_AN_EXEC,
    };
    did.get_or_init(|| {
        let (tell, all) = channel();
        carrick_bare::alone(LIMIT, move || {
            for &case in slice_2(host()) {
                let did = does(&Case { form, ..case }).unwrap_or_else(Did::Otherwise);
                tell.send((case, did)).expect("somebody asks")
            }
        });
        all.iter().collect()
    })
}
fn host() -> TargetArch {
    TargetArch::host().expect("one of our two CPUs")
}
/// Each has a machine of its own. So one that breaks it, or never ends, takes nobody else along: that is an error, and says why.
fn does(case: &Case) -> Result<Did, String> {
    let kernel = System::from_kernel_file(KERNEL.clone());
    // In `init` and `kills` a child computes for ever, and there are no time slices yet. So on one CPU process 1 would never get a
    // turn again. `thousand` needs 84 MiB.
    let machine = Machine::builder(kernel).cpus(2).memory(256 << 20);
    let machine = machine.start(HANGS).map_err(says)?;
    let running = machine.run(launch_case(case)).map_err(says)?;
    ends_in_time(&machine, &running)?;
    let output = running.wait_with_output().map_err(says)?;
    // Nothing is left of its programs, or the kernel doesn't halt with `DONE`, and then this fails.
    let counts = machine.shutdown_counted(Duration::ZERO).map_err(says)?;
    let linux = record_of(&case.recorded_as(), host()).map_err(says)?;
    let did = digest(case, &output)?;
    if counts.kernel[Count::UnknownCall as usize] > 0 {
        let both = differs::difference(&linux, &did);
        return Ok(Did::Unwritten(both.ok_or("it says too much")?));
    }
    compare_run(&linux, &linux.kernel, &did).map_err(says)?;
    Ok(Did::TheSame)
}
fn says(why: impl Debug) -> String {
    format!("{why:?}")
}
/// If it doesn't, that's an error, with what the CPUs did.
fn ends_in_time(machine: &Machine, program: &Running) -> Result<(), String> {
    thread::scope(|all| {
        let (over, ended) = channel::<()>();
        let watcher = all.spawn(move || match ended.recv_timeout(HANGS) {
            Err(RecvTimeoutError::Timeout) => {
                let did = machine.give_up();
                Err(format!("it hasn't ended after {HANGS:?}\n{did}"))
            }
            Ok(()) | Err(RecvTimeoutError::Disconnected) => Ok(()),
        });
        let end = program.wait();
        drop(over);
        watcher.join().expect("it only looks")?;
        end.map(|_| ()).map_err(says)
    })
}

/// Whatever has all that it asks for does what it does on real Linux.
mod every_form_of_every_program {
    use super::*;

    fn all_as_on_linux(form: Form) {
        let wrong = all_did(form).iter().filter_map(|(case, did)| match did {
            Did::Otherwise(how) => Some(format!("{}: {how}", case.name)),
            Did::TheSame | Did::Unwritten(_) => None,
        });
        let wrong: Vec<_> = wrong.collect();
        assert!(wrong.is_empty(), "not as on Linux:\n{}", wrong.join("\n"))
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
/// Whatever lacks something has a file in `differs`, and does exactly what is in there, in every form. A program that had all that it
/// asks for still has it, or it would need a file. And one that has it now leaves its file behind, or nobody would notice if it
/// lost it again.
#[test]
fn no_unwritten_case() {
    let mut files: BTreeSet<_> = differs::all(host())
        .expect("a folder")
        .into_iter()
        .collect();
    let mut wrong = Vec::new();
    for form in Form::ALL {
        for &(case, ref did) in all_did(form) {
            let name = case.as_a(form).recorded_as().name;
            let Did::Unwritten(both) = did else { continue };
            files.remove(name);
            match differs::read(name, host()) {
                Ok(says) if says == *both => {}
                Ok(_) => wrong.push(format!("{form:?}: {name} differs otherwise now:\n{both}")),
                Err(why) => {
                    let path = differs::path(name, host());
                    let path = path.display();
                    wrong.push(format!(
                        "{form:?}: unwritten calls, and {path}: {why}\n{both}"
                    ))
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert!(
        files.is_empty(),
        "these have all that they ask for, so their files in `differs` go: {files:#?}"
    )
}
