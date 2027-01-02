//! One of the ladder's programs on carrick, and what it does on real Linux. [`native`] compares the two.
use crate::{
    directly::{its_limit, its_mounts},
    facts::{Mounted, Tasks},
    native::{self, NativeRecord, RecordStatus, RunDigest, record_of},
    packed::{tree, with_the_lines},
    programs::{
        Case, Files, Finds, Form, ProgramKind, Runs, Spec, TargetArch, Timed, brought,
        committed_bytes, named,
    },
    toy::{TOY, TOY_WITH_A_CLOCK},
};
use carrick::{End, Error, LaunchSpec, Machine, Output, Stdin, Stdio};
use carrick_bare::HangLimit;
use carrick_elf::{
    Address, FileHeader, FileKind, FileOffset, Ident, Machine as Cpu, Segment, SegmentFlags,
    SegmentKind,
};
use carrick_linux::{
    About, Container, Contents, Features, Gid, Image, Memory, Mode, Packer, Size, TreePath, Uid,
    WallTime,
};
use carrick_linux_abi::{
    First, HEAD, MountAt, MountList, Parsed, Payload, Program, Status, TreeLimit,
};
use carrick_wire::{Writer, wrong};
use std::{
    collections::HashMap,
    ffi::{CStr, CString},
    fmt::Display,
    io, iter,
    num::NonZeroU64,
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};

/// More than any program of the list writes, but for the timed ones.
const ALL: Stdio = Stdio::Captured { most: 1 << 20 };

/// The memory of a test machine in which programs shall find so much. A kernel with planted mistakes has one more block of 2 MiB for its code, and a
/// machine has that on top. So its programs find as much as beside a plain kernel, and say the same.
///
/// Bare: bytes, as `Builder::memory` takes them.
pub const fn beside_the_code(memory: u64) -> u64 {
    if cfg!(carrick_planted) {
        memory + (2 << 20)
    } else {
        memory
    }
}

/// How long the kernel has to answer, whenever a test or a tool kills a program or ends a machine. It's no measure of anything: it only
/// ends what would hang otherwise.
///
/// A kernel that is well needs far less, on our own arm64 CPU too, where this is three times as long ([`HangLimit::time`]). A whole test
/// of `line.rs` takes 25 s there on a slow day, with all of its programs. A test that has less time than this in all says itself that it
/// hangs, as before.
pub const ANSWERS: HangLimit = HangLimit::secs(60);
/// The test that runs [`alone`](carrick_bare::alone) waits for this machine from now on, and that is a step. If it never ends, it says
/// what everybody waited for.
pub fn watched(machine: Machine) -> Machine {
    let watched = machine.watched();
    carrick_bare::if_it_hangs(move |says| watched.gives_up(ANSWERS.time(), says));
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
            let why = last_words(machine.give_up(ANSWERS.time()));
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
/// The same for a test that goes through cases and puts the name of this one before it. What the kernel says comes first, and where it was after
/// that, because its place moves with every change of the code. So a list can name both the case and the words.
pub fn gives_up(why: &Error) -> String {
    let Error::Kernel(wreck) = why else {
        return format!("the machine is no good any more: {why:?}");
    };
    let Some(crash) = wreck.crashes.first() else {
        return format!("no CPU has stopped: {why:?}");
    };
    // A panic says where it was in a line of its own.
    let words = crash.why.split_once('\n');
    let words = words.filter(|_| !wrong!(ItsPlaceComesFirst));
    let words = words.map_or(&crash.why[..], |(_, words)| words);
    format!("the kernel gives up: {words}\n{why:?}")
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
        ProgramKind::Linux | ProgramKind::Std(_) => {
            let image = kept(spec.name, Form::First, || {
                image_of(vec![runs(spec.name, file)])
            });
            linux(features, image, spec.name, args)
        }
        ProgramKind::Toy => with_output(LaunchSpec::new(TOY, file)),
        ProgramKind::ToyWithAClock => with_output(LaunchSpec::new(TOY_WITH_A_CLOCK, file)),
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
/// How often the kernel tells its host which part of an image it will want soon: so often, if the host can bring many pages at once.
/// Any other host hears nothing.
pub fn if_it_brings(times: u64) -> u64 {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    let brings = carrick_kvm::brings_images().expect("KVM");
    // Neither a Mac nor a soft CPU has a call for it.
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    let brings = false;
    if brings { times } else { 0 }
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
/// The folders on which these trees are mounted. Docker makes them before it starts a container, and carrick does so only in a tree where it may write.
pub(crate) fn places_for(trees: &[Mounted], packer: &mut Packer<'_>) {
    let about = About {
        user: Uid(0),
        group: Gid(0),
        mode: Mode(0o755),
        modified: WallTime(0),
    };
    for tree in trees {
        let path = tree.at();
        let above = path.match_indices('/').skip(1).map(|(end, _)| &path[..end]);
        for folder in above.chain([path]) {
            let folder = TreePath::new(folder).expect("a path");
            packer.folder(&folder, about).expect("no file has its name")
        }
    }
}
/// One image for each case, however often it runs. A machine keeps every image that it has seen.
fn kept(name: &str, form: Form, image: impl FnOnce() -> Image) -> Image {
    static ALL: Mutex<Option<HashMap<(String, Form), Image>>> = Mutex::new(None);
    let mut all = ALL.lock().expect("a panic ends the test");
    let all = all.get_or_insert_default();
    let its = all.entry((name.into(), form));
    its.or_insert_with(image).clone()
}
/// Starts what `first` says, with these variables and no others. A [`Container`] starts each program by the first of its arguments, and
/// gives it Docker's variables too.
pub fn start(image: Image, first: &First<'_>, args: &[CString], env: &[CString]) -> LaunchSpec {
    fn texts(all: &[CString]) -> Vec<&CStr> {
        all.iter().map(CString::as_c_str).collect()
    }
    let (args, env) = (texts(args), texts(env));
    let len = Payload::len(first, &args, &env).expect("they are all in memory");
    let mut payload = vec![0; len];
    Payload::write(first, &args, &env, &mut payload).expect("room for all of it");
    let any = Container::new(image).command(["any"]);
    LaunchSpec {
        payload,
        ..any.launch().expect("a command")
    }
}
/// The first argument says which file it is too.
pub(crate) fn by_its_name(
    features: Features,
    image: Image,
    args: &[CString],
    env: &[CString],
) -> LaunchSpec {
    with_trees(&[], features, image, args, env)
}
/// The same with these trees in memory. One that is in another comes after it, as Docker mounts them.
pub(crate) fn with_trees(
    trees: &[Mounted],
    features: Features,
    image: Image,
    args: &[CString],
    env: &[CString],
) -> LaunchSpec {
    let paths: Vec<_> = trees.iter().map(|one| text(one.at())).collect();
    let mounts = trees.iter().zip(&paths).map(|(one, path)| MountAt {
        path,
        limit: NonZeroU64::new(one.limit().bytes()).map(TreeLimit),
        programs: one.programs(),
    });
    let mut mounts: Vec<_> = mounts.collect();
    mounts.sort_by_key(|one| one.path.count_bytes());
    let mut bytes = vec![0; MountList::len(&mounts).expect("a few")];
    let first = First {
        path: args.first().expect("a name"),
        folder: c"/",
        features,
        mounts: MountList::write(&mounts, &mut bytes).expect("a few"),
    };
    start(image, &first, args, env)
}

/// What `against-docker` times. It finds the same in Docker, and is told the same there.
pub fn launch_timed(timed: &Timed) -> io::Result<LaunchSpec> {
    let words = timed.words();
    if let Runs::Line(image, _) = timed.runs {
        let image = match timed.finds {
            Finds::OnlyItsOwn => image.packed(host())?,
            Finds::TheLines => with_the_lines(image, host())?,
        };
        let container = Container::new(image).command(words);
        let container = match timed.tree {
            Some(tree) => {
                let limit = Size::bytes(tree.limit().bytes()).map_err(io::Error::other)?;
                container.mount(tree.at(), Memory::with_limit(limit))
            }
            None => container,
        };
        return container
            .launch()
            .map(with_output)
            .map_err(io::Error::other);
    }
    let files = timed.files().into_iter();
    let mut all = Packer::new();
    places_for(timed.tree.as_slice(), &mut all);
    let image = packed(all, files.map(|spec| runs(spec.name, file(spec))).collect());
    let words: Vec<_> = words.iter().map(|word| text(word)).collect();
    Ok(with_output(with_trees(
        timed.tree.as_slice(),
        Features::default(),
        image,
        &words,
        &[],
    )))
}

/// A case as [`native`] runs it on real Linux: each program is at `/` and its name. Its image is kept for the next time.
pub fn launch_case(case: &Case) -> LaunchSpec {
    case_with(case, |runs| kept(runs.name, runs.form, || image_for(runs)))
}
/// Whether a case's trees have the limits that its facts say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Limits {
    AsInItsFacts,
    Nowhere,
}
/// This case's program, its files and its trees, and other arguments.
pub fn launch_case_with(case: &Case, args: &[&str], limits: Limits) -> LaunchSpec {
    let image = kept(case.name, case.form, || image_for(case));
    let started = case.started();
    let args = started
        .iter()
        .map(String::as_str)
        .take(1)
        .chain(args.iter().copied());
    let args: Vec<_> = args.map(text).collect();
    let trees = its_mounts(case).iter().map(|tree| match limits {
        Limits::AsInItsFacts => *tree,
        Limits::Nowhere => tree.without_a_limit(),
    });
    let trees: Vec<_> = trees.collect();
    with_output(with_trees(&trees, Features::default(), image, &args, &[]))
}
/// The same as [`launch_case`] for whoever runs each case once. Its image goes with its machine: each one is an open file, and a Mac allows 256.
pub fn launch_case_once(case: &Case) -> LaunchSpec {
    case_with(case, image_for)
}
fn case_with(case: &Case, image: impl FnOnce(&Case) -> Image) -> LaunchSpec {
    if wrong!(OneNeverEnds) {
        match case.name {
            "first_child" => return launch(named("toy_spins"), &[]),
            "descriptors" => return launch(named("null"), &[]),
            _ => {}
        }
    }
    let runs = runs_as(case);
    let args: Vec<_> = runs.started().iter().map(|arg| text(arg)).collect();
    let env: Vec<_> = case.env.iter().map(|one| text(one)).collect();
    with_output(LaunchSpec {
        stdin: case.input.bytes().map_or(Stdin::Null, Stdin::Bytes),
        most_threads: its_limit(case).and_then(Tasks::most),
        ..with_trees(
            its_mounts(case),
            Features::default(),
            image(&runs),
            &args,
            &env,
        )
    })
}
/// The form in which it really runs.
fn runs_as(case: &Case) -> Case {
    let mut runs = *case;
    if wrong!(EverybodyIsProcess1) {
        runs.form = Form::First;
    }
    if runs.form == Form::Execed && wrong!(NobodyBecomesAProgram) {
        runs.form = Form::Child;
    }
    runs
}
/// All that its image has then.
fn image_for(runs: &Case) -> Image {
    let mut all = match runs.files {
        Files::NotAsked => Packer::new(),
        Files::Of(image) => tree(image, host()).expect("its files are committed").0,
    };
    places_for(its_mounts(runs), &mut all);
    packed(all, files(runs))
}
/// What lies at `/` then. Its own file comes first.
fn files(case: &Case) -> Vec<InRoot> {
    let path = case.started().swap_remove(0);
    let name = path.trim_start_matches('/');
    let own = case.file(host()).expect("its files are committed");
    let beside = case.beside_it().filter(|its| *its != name);
    let beside = beside.map(|name| {
        let (runs, bytes) = brought(name, host()).expect("its file is committed");
        let name = name.to_string();
        InRoot { name, runs, bytes }
    });
    iter::once(runs(name, own)).chain(beside).collect()
}
fn text(text: &str) -> CString {
    CString::new(text).expect("no zeros")
}
/// How a case ended, and what it wrote. It's an error if a child's parent hasn't said how the child ended.
pub fn digest(case: &Case, output: &Output) -> Result<RunDigest, String> {
    let ended = status(output.end);
    let ended = match case.form {
        Form::First => ended,
        Form::Child | Form::Execed => native::status(ended, true)?,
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
    let args = iter::once(text(&format!("/{name}"))).chain(args.iter().map(|arg| text(arg)));
    with_output(by_its_name(features, image, &args.collect::<Vec<_>>(), &[]))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{named::case_of, programs::slice_2};
    use carrick_machine::{Crash, Wreck};
    use carrick_wire::{CpuId, Witness};

    /// The runner looks for a line with both, and for the case in it.
    #[test]
    fn a_crash_has_its_case_and_its_words_in_one_line() {
        let crash = Crash {
            cpu: CpuId(0),
            thread: 3,
            why: "panicked at crates/a/src/b.rs:237:17:\neach program has one from its start"
                .into(),
            site: [0; 5],
        };
        let wreck = Wreck {
            why: "CPU 0 gave up".into(),
            crashes: vec![crash],
            registers: Vec::new(),
            stood: None,
            left_behind: Vec::new(),
        };
        let said = format!("way_back: {}", gives_up(&Error::Kernel(wreck.into())));
        let line = said.lines().next().unwrap_or_default().to_owned().leak();
        assert_eq!(
            line, "way_back: the kernel gives up: each program has one from its start",
            "no list can name both"
        );
        let its = case_of(&Witness {
            test: "carrick-ladder cases_that_run_already_t_z",
            says: line,
            only_on: None,
        });
        assert_eq!(its, Some("way_back"));
        assert!(said.contains("b.rs:237:17"), "nobody knows where it was");
        let other = gives_up(&Error::Stopped);
        assert_eq!(other, "the machine is no good any more: Stopped");
    }

    /// In a child and after an `execve` a case says the same. So only this notices if there is no `execve`.
    #[test]
    fn a_program_after_an_exec_is_another_ones_child() {
        let runs_it = file(named("runs_it"));
        for case in slice_2(host()) {
            let case = case.as_a(Form::Execed);
            let args = runs_as(&case).started();
            let program = format!("/{}", case.program);
            let want = [&["/runs_it", &program], case.args].concat();
            assert_eq!(args, want, "{} begins as itself", case.name);
            let there = files(&case);
            assert_eq!(there[0].name, "runs_it");
            assert!(there[0].bytes == runs_it, "what runs {}", case.name);
            let its_own = there.iter().find(|file| file.name == case.program);
            let its_own = its_own.expect("the program lies beside it");
            assert!(its_own.runs && its_own.bytes == file(case.spec()))
        }
    }
}
