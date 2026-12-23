//! One of the ladder's Linux programs, on carrick and on real Linux. [`native`](crate::native) compares the two.
use crate::{
    native::{self, NativeRecord, RecordStatus, RunDigest},
    programs::{Spec, TargetArch, committed_bytes},
};
use carrick::{Error, LaunchSpec, Machine, Stdio};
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
/// With these arguments behind its name, and all of its output kept.
pub fn launch(spec: &Spec, args: &[&str]) -> LaunchSpec {
    let args = [spec.name].into_iter().chain(args.iter().copied());
    let args = args.map(|arg| CString::new(arg).expect("no zeros"));
    LaunchSpec {
        stdout: ALL,
        stderr: ALL,
        ..Program {
            file: file(spec),
            args: args.collect(),
            env: Vec::new(),
        }
        .into()
    }
}
/// What it did on carrick.
pub fn on_carrick(machine: &Machine, spec: &Spec) -> Result<RunDigest, Error> {
    let output = machine.run(launch(spec, &[]))?.wait_with_output()?;
    let status = Status::try_from(output.end).expect("Linux has such an end");
    let status = match status {
        Status::Exited(code) => RecordStatus::Exited(code.get()),
        Status::Signalled(signal) => RecordStatus::Signalled(signal.get().into()),
    };
    let (out, err) = (output.stdout.bytes, output.stderr.bytes);
    Ok(RunDigest::of(status, &out, &err))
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
