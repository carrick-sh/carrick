//! One of the ladder's programs on carrick, and what it does on real Linux. [`native`] compares the two.
use crate::{
    native::{self, NativeRecord, RecordStatus, RunDigest, record_of},
    programs::{Case, Form, ProgramKind, Spec, TargetArch, brought, committed_bytes, named},
    toy::TOY,
};
use carrick::{End, Error, LaunchSpec, Machine, Output, Stdio};
use carrick_linux::{Features, File, Program};
use carrick_linux_abi::Status;
use carrick_wire::wrong;
use std::{ffi::CString, iter};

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
    let mut runs = *case;
    if wrong!(OneNeverEnds) {
        match case.name {
            "first_child" => return launch(named("toy_spins"), &[]),
            "descriptors" => return launch(named("null"), &[]),
            _ => {}
        }
    }
    if wrong!(EverybodyIsProcess1) {
        runs.form = Form::First;
    }
    let text = |text: String| CString::new(text).expect("no zeros");
    let path = |name: &str| text(format!("/{name}"));
    let more = case.args.iter().map(|arg| text(arg.to_string()));
    let env = case.env.iter().map(|one| text(one.to_string()));
    let brings = case.brings.iter().map(|name| {
        let (runs, bytes) = brought(name, host()).expect("its file is committed");
        let path = path(name);
        File { path, runs, bytes }
    });
    with_output(LaunchSpec::from(Program {
        path: path(case.program),
        file: runs.file(host()).expect("its files are committed"),
        args: iter::once(path(case.program)).chain(more).collect(),
        env: env.collect(),
        features: Features::default(),
        brings: brings.collect(),
    }))
}
/// How a case ended, and what it wrote. It's an error if a child's parent hasn't said how the child ended.
pub fn digest(case: &Case, output: &Output) -> Result<RunDigest, String> {
    let ended = status(output.end);
    let ended = match case.form {
        Form::First => ended,
        Form::Child => native::status(ended)?,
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
