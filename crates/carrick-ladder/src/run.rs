//! One of the ladder's programs on carrick, and what it does on real Linux. [`native`] compares the two.
use crate::{
    native::{self, NativeRecord, RecordStatus, RunDigest, record_of},
    programs::{Case, Form, ProgramKind, Spec, TargetArch, brought, committed_bytes, named},
    toy::TOY,
};
use carrick::{End, Error, LaunchSpec, Machine, Output, Stdio};
use carrick_elf::{
    Address, FileHeader, FileKind, FileOffset, Ident, Machine as Cpu, Segment, SegmentFlags,
    SegmentKind,
};
use carrick_linux::{
    About, Container, Contents, Features, Gid, Image, Mode, Packer, TreePath, Uid, WallTime,
};
use carrick_linux_abi::{First, HEAD, Parsed, Payload, Program, Status};
use carrick_wire::{Writer, wrong};
use std::{
    collections::HashMap,
    ffi::{CStr, CString},
    iter,
    sync::Mutex,
};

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
    launch_with(Features::default(), spec, args)
}
fn launch_with(features: Features, spec: &Spec, args: &[&str]) -> LaunchSpec {
    let file = file(spec);
    match spec.kind {
        ProgramKind::Linux | ProgramKind::Std(_) => {
            let image = kept(spec.name, Form::First, || vec![runs(spec.name, file)]);
            linux(features, image, spec.name, args)
        }
        ProgramKind::Toy => with_output(LaunchSpec::new(TOY, file)),
        ProgramKind::Front => panic!("{} isn't a whole program", spec.name),
    }
}
fn cpu() -> Cpu {
    match host() {
        TargetArch::X86_64 => Cpu::X86_64,
        TargetArch::Aarch64 => Cpu::AARCH64,
    }
}
/// A program that wants to be loaded by the one at this path, as others want `ld.so`. It has no code itself.
pub fn loaded_by(path: &CStr) -> Vec<u8> {
    without_code(path.to_bytes_with_nul())
}
/// A program that nobody can run: it has one page, and may only read that. It's where none of the ladder's programs is. If this
/// path of an interpreter isn't empty, that one runs in its place.
pub fn without_code(path: &[u8]) -> Vec<u8> {
    const AT: Address = Address(0x7000_0000);
    let its = |kind, offset: usize, len: usize| Segment {
        kind,
        flags: SegmentFlags::READ,
        offset: FileOffset(offset as u64),
        address: AT,
        physical: AT,
        file_len: len as u64,
        memory_len: len as u64,
        align: HEAD as u64,
    };
    let mut segments = vec![its(SegmentKind::LOAD, 0, HEAD)];
    if !path.is_empty() {
        segments.push(its(SegmentKind::INTERPRETER, HEAD, path.len()))
    }
    let header = FileHeader {
        ident: Ident::ELF64,
        kind: FileKind::FIXED,
        machine: cpu(),
        version: 1,
        entry: AT,
        segments: FileOffset(size_of::<FileHeader>() as u64),
        sections: FileOffset(0),
        flags: 0,
        own_len: size_of::<FileHeader>() as u16,
        segment_len: size_of::<Segment>() as u16,
        segment_count: segments.len() as u16,
        section_len: 0,
        section_count: 0,
        section_names: 0,
    };
    let mut file = vec![0; HEAD];
    let mut to = Writer::new(&mut file);
    to.put(&header).expect("room for a header");
    for segment in &segments {
        to.put(segment).expect("room for two")
    }
    file.extend(path);
    file
}
/// One of our programs for this machine's CPU, as the kernel reads it. All of their headers are in the first page.
pub fn parsed(file: &[u8]) -> Program<'_> {
    let head = file.get(..HEAD).unwrap_or(file);
    match Program::parse(head, file.len() as u64, cpu()) {
        Ok(Parsed::Program(program)) => program,
        Ok(Parsed::More(_)) => panic!("its headers are further back"),
        Err(why) => panic!("it's no program: {why:?}"),
    }
}
/// A file for an image. It lies at `/` and its name.
#[derive(Clone, Debug)]
pub struct InRoot {
    pub name: String,
    /// May it be run? If not, `execve` says EACCES.
    pub runs: bool,
    pub bytes: Vec<u8>,
}
pub fn runs(name: &str, bytes: Vec<u8>) -> InRoot {
    InRoot {
        name: name.into(),
        runs: true,
        bytes,
    }
}
/// With these files, and what carrick puts into each image.
pub fn image_of(files: Vec<InRoot>) -> Image {
    packed(Packer::new(), files)
}
/// The same with whatever somebody has packed before.
pub fn packed(mut packer: Packer<'_>, files: Vec<InRoot>) -> Image {
    for InRoot { name, runs, bytes } in files {
        let about = About {
            user: Uid(0),
            group: Gid(0),
            mode: Mode(if runs { 0o755 } else { 0o644 }),
            modified: WallTime(0),
        };
        let at = |path: &str| TreePath::new(format!("/{path}")).expect("a name");
        if let Some((folder, _)) = name.rsplit_once('/') {
            let mode = Mode(0o755);
            let there = packer.folder(&at(folder), About { mode, ..about });
            there.expect("no file has its name")
        }
        let file = packer.file(&at(&name), about, Contents::Here(bytes));
        file.expect("nothing else is there")
    }
    Image::of(packer).expect("room for an image")
}
/// One image for each case, however often it runs. A machine keeps every image that it has seen.
fn kept(name: &str, form: Form, files: impl FnOnce() -> Vec<InRoot>) -> Image {
    static ALL: Mutex<Option<HashMap<(String, Form), Image>>> = Mutex::new(None);
    let mut all = ALL.lock().expect("a panic ends the test");
    let all = all.get_or_insert_default();
    let image = all.entry((name.into(), form));
    image.or_insert_with(|| image_of(files())).clone()
}
/// Starts what `first` says. A [`Container`] starts each program by the first of its arguments, and a test may want another.
pub fn start(image: Image, first: &First<'_>, args: &[CString], env: &[CString]) -> LaunchSpec {
    fn texts(all: &[CString]) -> Vec<&CStr> {
        all.iter().map(CString::as_c_str).collect()
    }
    let (args, env) = (texts(args), texts(env));
    let len = Payload::len(first, &args, &env).expect("they are all in memory");
    let mut payload = vec![0; len];
    Payload::write(first, &args, &env, &mut payload).expect("room for all of it");
    LaunchSpec {
        payload,
        ..Container::new(image).into()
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
    let image = kept(case.name, runs.form, || {
        let brings = case.brings.iter().filter(|name| **name != case.program);
        let brings = brings.map(|name| {
            let (runs, bytes) = brought(name, host()).expect("its file is committed");
            let name = name.to_string();
            InRoot { name, runs, bytes }
        });
        let own = runs.file(host()).expect("its files are committed");
        let own = self::runs(case.program, own);
        iter::once(own).chain(brings).collect()
    });
    let args = iter::once(format!("/{}", case.program));
    let args = args.chain(case.args.iter().map(|arg| arg.to_string()));
    let env = case.env.iter().map(|one| text(one)).collect();
    with_output(LaunchSpec::from(Container {
        env,
        ..Container::new(image).command(args)
    }))
}
fn text(text: &str) -> CString {
    CString::new(text).expect("no zeros")
}
/// How a case ended, and what it wrote. It's an error if a child's parent hasn't said how the child ended.
pub fn digest(case: &Case, output: &Output) -> Result<RunDigest, String> {
    let ended = status(output.end);
    let ended = match case.form {
        Form::First => ended,
        Form::Child => native::status(ended, true)?,
    };
    let (out, err) = (&output.stdout.bytes, &output.stderr.bytes);
    Ok(RunDigest::of(ended, out, err))
}
/// The same for a Linux program that isn't on any list.
pub fn launch_file(file: Vec<u8>, name: &str, args: &[&str]) -> LaunchSpec {
    let image = image_of(vec![runs(name, file)]);
    linux(Features::default(), image, name, args)
}
fn linux(features: Features, image: Image, name: &str, args: &[&str]) -> LaunchSpec {
    let args = iter::once(format!("/{name}")).chain(args.iter().map(|arg| arg.to_string()));
    with_output(LaunchSpec::from(Container {
        env: Vec::new(),
        features,
        ..Container::new(image).command(args)
    }))
}
pub(crate) fn with_output(launch: LaunchSpec) -> LaunchSpec {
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
