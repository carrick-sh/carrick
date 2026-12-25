//! One of the ladder's programs on carrick, and what it does on real Linux. [`native`] compares the two.
use crate::{
    native::{self, NativeRecord, RecordStatus, RunDigest, record_of},
    programs::{Case, Form, ProgramKind, Spec, TargetArch, brought, committed_bytes, named},
    toy::TOY,
};
use carrick::{End, Error, LaunchSpec, Machine, Output, Stdin, Stdio};
use carrick_linux::{Features, File, Program};
use carrick_linux_abi::Status;
use carrick_wire::wrong;
use std::{
    ffi::CString,
    fmt::Display,
    thread,
    time::{Duration, Instant},
};

/// More than any program of the list writes, but for the timed ones.
const ALL: Stdio = Stdio::Captured { most: 1 << 20 };

/// The test that runs [`alone`](carrick_bare::alone) waits for this machine from now on, and that is a step. If it never ends, it says
/// what everybody waited for.
pub fn watched(machine: Machine) -> Machine {
    let watched = machine.watched();
    carrick_bare::if_it_hangs(move |says| watched.gives_up(says));
    carrick_bare::step();
    machine
}
/// Until something is so that the kernel tells nobody, such as that every CPU sleeps. A test looks into the machine's memory for that.
///
/// If the machine stops meanwhile, this hears of it at once. It never says that something hasn't come, if there's nobody left whom
/// it could come from: the error is what the kernel has said (#5006). `is_late` says for how long or since when the machine has gone on
/// for nothing, once that is too much: [`within`], or a [`GetsOn`](crate::gets_on::GetsOn). Then it is ended here, and the error
/// says how it stood.
pub fn until<Late: Display>(
    machine: &Machine,
    mut is_late: impl FnMut() -> Option<Late>,
    mut ready: impl FnMut() -> bool,
) -> Result<(), String> {
    while !ready() {
        let late = is_late();
        if (late.is_some() || !wrong!(NobodyLooksWhetherItRuns))
            && let Some(why) = machine.over_by_now()
        {
            return Err(last_words(why));
        }
        if let Some(late) = late {
            let why = last_words(machine.give_up());
            return Err(format!("the machine still ran {late}. {why}"));
        }
        thread::yield_now()
    }
    Ok(())
}
/// For [`until`]: from now on it may take so long.
pub fn within(limit: Duration) -> impl FnMut() -> Option<String> {
    let since = Instant::now();
    move || (since.elapsed() > limit).then(|| format!("after {limit:?}"))
}
/// What a machine says that is no good any more: the kernel's own words, if there are any.
pub fn last_words(why: Error) -> String {
    let Error::Kernel(wreck) = why else {
        return format!("the machine is no good any more: {why:?}");
    };
    if wreck.crashes.is_empty() {
        return format!("no CPU has stopped: {wreck}");
    }
    let why = wreck.crashes.iter().map(|crash| crash.why.as_str());
    format!(
        "the kernel gives up: {}",
        why.collect::<Vec<_>>().join("; ")
    )
}
fn host() -> TargetArch {
    TargetArch::host().expect("one of our two CPUs")
}
fn file(spec: &Spec) -> Vec<u8> {
    committed_bytes(spec, host()).expect("its file is committed")
}
/// With these arguments behind its name, and all of its output kept. The toy's programs have no arguments.
pub fn launch(spec: &Spec, args: &[&str]) -> LaunchSpec {
    launch_with(Features::default(), spec, args)
}
fn launch_with(features: Features, spec: &Spec, args: &[&str]) -> LaunchSpec {
    let file = file(spec);
    match spec.kind {
        ProgramKind::Linux | ProgramKind::Std(_) => linux(features, file, spec.name, args),
        ProgramKind::Toy => with_output(LaunchSpec::new(TOY, file)),
        ProgramKind::Front => panic!("{} isn't a whole program", spec.name),
    }
}
/// A case as [`native`] runs it on real Linux: each program is at `/` and its name.
pub fn launch_case(case: &Case) -> LaunchSpec {
    if wrong!(OneNeverEnds) {
        match case.name {
            "first_child" => return launch(named("toy_spins"), &[]),
            "descriptors" => return launch(named("null"), &[]),
            _ => {}
        }
    }
    with_output(LaunchSpec {
        stdin: case.input.bytes().map_or(Stdin::Null, Stdin::Bytes),
        ..started(case).into()
    })
}
/// What process 1 is then, and what lies beside it.
fn started(case: &Case) -> Program {
    let mut runs = *case;
    if wrong!(EverybodyIsProcess1) {
        runs.form = Form::First;
    }
    if runs.form == Form::Execed && wrong!(NobodyBecomesAProgram) {
        runs.form = Form::Child;
    }
    let text = |text: String| CString::new(text).expect("no zeros");
    let args: Vec<_> = runs.started().into_iter().map(text).collect();
    let env = case.env.iter().map(|one| text(one.to_string()));
    let brings = runs.beside_it().map(|name| {
        let (runs, bytes) = brought(name, host()).expect("its file is committed");
        let path = text(format!("/{name}"));
        File { path, runs, bytes }
    });
    Program {
        path: args[0].clone(),
        file: runs.file(host()).expect("its files are committed"),
        env: env.collect(),
        features: Features::default(),
        brings: brings.collect(),
        args,
    }
}
/// How a case ended, and what it wrote. It's an error if a child's parent hasn't said how the child ended.
pub fn digest(case: &Case, output: &Output) -> Result<RunDigest, String> {
    let ended = status(output.end);
    let ended = match case.form {
        Form::First => ended,
        Form::Child | Form::Execed => native::status(ended)?,
    };
    let (out, err) = (&output.stdout.bytes, &output.stderr.bytes);
    Ok(RunDigest::of(ended, out, err))
}
/// The same for a Linux program that isn't on any list.
pub fn launch_file(file: Vec<u8>, name: &str, args: &[&str]) -> LaunchSpec {
    linux(Features::default(), file, name, args)
}
fn linux(features: Features, file: Vec<u8>, name: &str, args: &[&str]) -> LaunchSpec {
    let args = [name].into_iter().chain(args.iter().copied());
    let args = args.map(|arg| CString::new(arg).expect("no zeros"));
    with_output(LaunchSpec::from(Program {
        file,
        args: args.collect(),
        features,
        ..Program::default()
    }))
}
fn with_output(launch: LaunchSpec) -> LaunchSpec {
    LaunchSpec {
        stdout: ALL,
        stderr: ALL,
        ..launch
    }
}
/// What it did on carrick, with these features.
pub fn on_carrick(machine: &Machine, features: Features, spec: &Spec) -> Result<RunDigest, Error> {
    let output = machine
        .run(launch_with(features, spec, &[]))?
        .wait_with_output()?;
    let (out, err) = (output.stdout.bytes, output.stderr.bytes);
    Ok(RunDigest::of(status(output.end), &out, &err))
}
/// How it ended, as Linux says it.
pub fn status(end: End) -> RecordStatus {
    match Status::try_from(end).expect("Linux has such an end") {
        Status::Exited(code) => RecordStatus::Exited(code.get()),
        Status::Signalled(signal) => RecordStatus::Signalled(signal.get().into()),
    }
}
/// What it does on real Linux. `tests/native.rs` asks Linux again, whenever it runs on one.
pub fn on_linux(spec: &Spec) -> NativeRecord {
    record_of(&Case::plain(spec.name), host()).expect("its record")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::programs::slice_2;

    /// In a child and after an `execve` a case says the same. So only this notices if there is no `execve`.
    #[test]
    fn a_program_after_an_exec_is_another_ones_child() {
        let runs_it = file(named("runs_it"));
        for case in slice_2(host()) {
            let begins = started(&case.as_a(Form::Execed));
            let text = |text: &CString| text.to_str().expect("our own names").to_owned();
            let args: Vec<_> = begins.args.iter().map(text).collect();
            let program = format!("/{}", case.program);
            assert!(begins.file == runs_it, "{} begins as itself", case.name);
            assert_eq!(text(&begins.path), "/runs_it");
            assert_eq!(args[..2], ["/runs_it", &program]);
            assert_eq!(args[2..], *case.args);
            let mut there = begins.brings.iter();
            let its_own = there.find(|file| text(&file.path) == program);
            let its_own = its_own.expect("the program lies beside it");
            assert!(its_own.runs && its_own.bytes == file(case.spec()))
        }
    }
}
