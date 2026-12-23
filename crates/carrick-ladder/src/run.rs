//! One of the ladder's programs on carrick, and what it does on real Linux. [`native`] compares the two.
use crate::{
    native::{self, NativeRecord, RecordStatus, RunDigest},
    programs::{ProgramKind, Spec, TargetArch, committed_bytes},
    toy::TOY,
};
use carrick::{End, Error, LaunchSpec, Machine, Stdio};
use carrick_linux::Program;
use carrick_linux_abi::Status;
use std::ffi::CString;

/// More than any program of the list writes, but for the timed ones.
const ALL: Stdio = Stdio::Captured { most: 1 << 20 };

fn host() -> TargetArch {
    TargetArch::host().expect("one of our two CPUs")
}
fn file(spec: &Spec) -> Vec<u8> {
    committed_bytes(spec, host()).expect("its file is committed")
}
/// With these arguments behind its name, and all of its output kept. The toy's programs have no arguments.
pub fn launch(spec: &Spec, args: &[&str]) -> LaunchSpec {
    let file = file(spec);
    match spec.kind {
        ProgramKind::Linux => launch_file(file, spec.name, args),
        ProgramKind::Toy => with_output(LaunchSpec::new(TOY, file)),
    }
}
/// The same for a Linux program that isn't on any list.
pub fn launch_file(file: Vec<u8>, name: &str, args: &[&str]) -> LaunchSpec {
    let args = [name].into_iter().chain(args.iter().copied());
    let args = args.map(|arg| CString::new(arg).expect("no zeros"));
    with_output(LaunchSpec::from(Program {
        file,
        args: args.collect(),
        env: Vec::new(),
    }))
}
fn with_output(launch: LaunchSpec) -> LaunchSpec {
    LaunchSpec {
        stdout: ALL,
        stderr: ALL,
        ..launch
    }
}
/// What it did on carrick.
pub fn on_carrick(machine: &Machine, spec: &Spec) -> Result<RunDigest, Error> {
    let output = machine.run(launch(spec, &[]))?.wait_with_output()?;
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
/// What it does on real Linux: right now if this is one, else from the record.
pub fn on_linux(spec: &Spec) -> NativeRecord {
    let (host, file) = (host(), file(spec));
    #[cfg(target_os = "linux")]
    {
        use crate::programs::committed_path;
        let ran = native::run_once(&committed_path(spec, host)).expect("Linux runs it");
        let kernel = native::linux_kernel_release().expect("its version");
        native::record_from_run(spec, host, &file, kernel, &ran)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let path = native::record_path(spec, host);
        native::load_and_verify_program(&path, spec.name, host.name(), &file).expect("its record")
    }
}
