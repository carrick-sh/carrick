//! The committed ladder test programs and the `rustc` build that reproduces them.
//!
//! Each program is a single `#![no_std]` `#![no_main]` Rust file compiled by the pinned `rustc`
//! alone (no C, no assembler, no linker script). The ones with Rust's standard library are a Cargo package,
//! `programs/std`.

use crate::{
    directly,
    early::{self, Image},
    facts::{self, Container, Mib, Mounted},
    forms,
    images::Official,
    native::say_now,
    times::HUGE_FROM,
    toy::MAX_CODE,
};
use carrick_linux_abi::Call;
use carrick_wire::wrong;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, fs, io,
    path::{Path, PathBuf},
    process::Command,
    sync::LazyLock,
};

/// Linux's calls that do something: each has a file in `calls`. `tests/linux.rs` and `tests/features.rs` ask a running kernel for
/// all the others, the second one without a real machine, and `docs/linux.md` has a line for each of these.
pub static WRITTEN: LazyLock<Vec<Call>> =
    LazyLock::new(|| facts::calls().map(|works| works.call).collect());

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetArch {
    X86_64,
    Aarch64,
}

impl TargetArch {
    pub const ALL: [TargetArch; 2] = [TargetArch::X86_64, TargetArch::Aarch64];

    pub const fn name(self) -> &'static str {
        match self {
            TargetArch::X86_64 => "x86_64",
            TargetArch::Aarch64 => "aarch64",
        }
    }

    pub const fn triple(self) -> &'static str {
        match self {
            TargetArch::X86_64 => "x86_64-unknown-none",
            TargetArch::Aarch64 => "aarch64-unknown-none-softfloat",
        }
    }

    /// For the programs with the standard library.
    const fn musl(self) -> &'static str {
        match self {
            TargetArch::X86_64 => "x86_64-unknown-linux-musl",
            TargetArch::Aarch64 => "aarch64-unknown-linux-musl",
        }
    }

    pub fn host() -> Option<TargetArch> {
        match std::env::consts::ARCH {
            "x86_64" => Some(TargetArch::X86_64),
            "aarch64" => Some(TargetArch::Aarch64),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProgramKind {
    /// Static ELF64 Linux executable.
    Linux,
    /// The same, with Rust's standard library and musl. For each CPU, all of them that came together are in one archive,
    /// because they are large and nearly alike.
    Std(Archive),
    /// Flat position-independent machine code for the toy personality (`<= 256` bytes).
    Toy,
    /// The same, for the toy whose programs have a page with the time.
    ToyWithAClock,
    /// The same, but for Linux and not a program by itself: it goes in front of one.
    Front,
}

/// The first part of its file's name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Archive(pub &'static str);
impl Archive {
    /// Does this machine build them with the same bytes as the x86-64 machine that built the archive? Cargo's hashes depend on the kind
    /// of machine. On arm64 only slice 2's all come out alike: `programs/std/README.md`. An x86-64 machine compares every one, for both CPUs.
    pub fn comes_out_alike_here(self) -> bool {
        cfg!(target_arch = "x86_64") || self.0 == "std"
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spec {
    pub name: &'static str,
    pub kind: ProgramKind,
}
impl Spec {
    /// Whether there is one for this CPU.
    pub fn is_for(&self, arch: TargetArch) -> bool {
        arch == TargetArch::Aarch64 || !ARM64_ONLY.contains(&self.name)
    }
}

/// Slice 1's own.
pub static LINUX: LazyLock<Vec<Spec>> = LazyLock::new(|| facts::due(facts::Origin::SliceOne));

pub const TOY: &[Spec] = &[
    Spec {
        name: "toy_hello",
        kind: ProgramKind::Toy,
    },
    Spec {
        name: "toy_token",
        kind: ProgramKind::Toy,
    },
    Spec {
        name: "toy_keeps",
        kind: ProgramKind::Toy,
    },
    Spec {
        name: "toy_lost",
        kind: ProgramKind::Toy,
    },
    Spec {
        name: "toy_undefined",
        kind: ProgramKind::Toy,
    },
    Spec {
        name: "toy_calls",
        kind: ProgramKind::Toy,
    },
    Spec {
        name: "toy_pages",
        kind: ProgramKind::Toy,
    },
    Spec {
        name: "toy_endless",
        kind: ProgramKind::Toy,
    },
    Spec {
        name: "toy_spins",
        kind: ProgramKind::Toy,
    },
    Spec {
        name: "toy_passes",
        kind: ProgramKind::Toy,
    },
    Spec {
        name: "toy_computes",
        kind: ProgramKind::Toy,
    },
    Spec {
        name: "toy_meets",
        kind: ProgramKind::Toy,
    },
    Spec {
        name: "toy_counts",
        kind: ProgramKind::Toy,
    },
    Spec {
        name: "toy_image",
        kind: ProgramKind::Toy,
    },
    Spec {
        name: "toy_deep",
        kind: ProgramKind::Toy,
    },
    Spec {
        name: "toy_hoards",
        kind: ProgramKind::Toy,
    },
    Spec {
        name: "toy_jams",
        kind: ProgramKind::Toy,
    },
    Spec {
        name: "clock_sleeps",
        kind: ProgramKind::ToyWithAClock,
    },
    Spec {
        name: "clock_waits",
        kind: ProgramKind::ToyWithAClock,
    },
    Spec {
        name: "clock_reads",
        kind: ProgramKind::ToyWithAClock,
    },
    Spec {
        name: "clock_asks",
        kind: ProgramKind::ToyWithAClock,
    },
    Spec {
        name: "clock_counts",
        kind: ProgramKind::ToyWithAClock,
    },
];

/// For Linux too, but what it does is for its arguments to say. So there is no record of it.
pub const ASKS: Spec = Spec {
    name: "asks",
    kind: ProgramKind::Linux,
};

/// Takes all the memory of its machine. Real Linux has more of that than anybody wants to lose, so there is no record.
pub const TAKES: Spec = linux("takes");
/// Makes the calls of a list with any arguments at all: [`any_calls`](crate::any_calls). They may do anything to their machine, so it never runs
/// on real Linux.
pub const ANY_CALLS: Spec = linux("any_calls");
/// On real Linux, it becomes another one, started as carrick would start it.
pub const START: Spec = linux("start");
/// Becomes another one too, but on a Linux that doesn't have one of its calls. Or it says which calls that one makes.
pub const REFUSES: Spec = linux("refuses");
/// Makes the one call that `refuses` needs too. A test looks whether it's still refused and heard, and carrick never runs it.
pub const SENDS: Spec = linux("sends");
/// Kills one process of the container that `docker exec` starts it in, and carrick never runs it.
pub const KILLS_ONE: Spec = linux("kills_one");
/// Says how real Linux ran it. A test compares that with what we mean to have, and carrick never runs it.
pub const SURROUNDINGS: Spec = linux("surroundings");
/// Runs another one on real Linux, with the arguments that follow, and says how long that took: for `against-docker`.
pub const TIMES: Spec = linux("times");
/// Starts another one as its child: for [`Form::Execed`].
const RUNS_IT: Spec = linux("runs_it");
/// Not a program by itself: [`Form::Child`] puts it in front of one.
const IN_A_CHILD: Spec = Spec {
    name: "in_a_child",
    kind: ProgramKind::Front,
};
/// Ends with 0. It is `/bin/true` for the programs that are only recorded.
pub const NOTHING: Spec = linux("nothing");
/// Says how it was started. The scripts of our own image want it: [`yardstick`](crate::yardstick).
pub const INTERPRETS: Spec = linux("interprets");
/// Keeps the standard input for a program that reads it, because [`START`] and [`REFUSES`] open `/dev/null` in its place.
pub const KEEPS_INPUT: Spec = linux("keeps_input");

/// Slice 2, children: the programs of our own.
pub static CHILDREN: LazyLock<Vec<Spec>> = LazyLock::new(|| facts::due(facts::Origin::Ours));

/// Written from the manual pages alone: one for each call or family of calls, and named after it. Each asks its call what the page
/// promises, and what real Linux says where the page leaves something open. Those for calls of a later slice are in [`early`] until
/// it begins. [`facts`] says how to add one.
///
/// What they say doesn't depend on who runs them as the first process of a container. Elsewhere `getppid` could say something else
/// in two lines: if its own parent ends meanwhile, or if it runs in a process that asks for orphans.
pub static MANUALS: LazyLock<Vec<Spec>> = LazyLock::new(|| facts::due(facts::Origin::Manual));

pub(crate) const fn linux(name: &'static str) -> Spec {
    Spec {
        name,
        kind: ProgramKind::Linux,
    }
}

/// Slice 2's programs from the old carrick: the ones that `docs/design/linux-tests.md` gives it.
pub static STD: LazyLock<Vec<Spec>> = LazyLock::new(|| facts::due(facts::Origin::Old));
/// No other CPU has what these ask for.
static ARM64_ONLY: LazyLock<Vec<&str>> = LazyLock::new(|| {
    let its = facts::programs().filter(|program| program.only_on_arm64.is_some());
    its.map(|program| program.spec.name).collect()
});

pub(crate) const fn in_archive(name: &'static str, archive: Archive) -> Spec {
    Spec {
        name,
        kind: ProgramKind::Std(archive),
    }
}

/// Every committed program, but for those of a slice that hasn't begun: [`early`].
pub fn all() -> impl Iterator<Item = &'static Spec> {
    let others = [
        &ASKS,
        &TAKES,
        &ANY_CALLS,
        &START,
        &REFUSES,
        &SENDS,
        &KILLS_ONE,
        &SURROUNDINGS,
        &TIMES,
        &NOTHING,
        &INTERPRETS,
        &KEEPS_INPUT,
        &RUNS_IT,
        &IN_A_CHILD,
    ];
    let linux = LINUX.iter().chain(CHILDREN.iter());
    let linux = linux.chain(MANUALS.iter()).chain(STD.iter());
    linux.chain(TOY).chain(others)
}

/// Who runs a program. What it does is the same, but for a few that ask who they are.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Form {
    /// Its container starts with it, so it is process 1.
    First,
    /// Process 1 has forked, its child is the program, and process 1 ends as that did. [`forms`] has the file for it.
    Child,
    /// The same, but process 1 is another program, `runs_it`, and its child has become this one. So a shell starts it.
    Execed,
}
impl Form {
    pub const ALL: [Form; 3] = [Form::First, Form::Child, Form::Execed];
}

/// One way to run a Linux program. Of each there is a record from real Linux.
///
/// The program is started by its path, `/` and its name, and that is its first argument too. What else it finds is
/// in `programs/surroundings.rs`, and `tests/native.rs` has the answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Case {
    /// The record's file has this name.
    pub name: &'static str,
    /// One of ours, by its name. Or [`Case::is_ours`] says no, and this is a path in the image: somebody else's program.
    pub program: &'static str,
    pub is_ours: bool,
    /// Behind its name.
    pub args: &'static [&'static str],
    /// Its whole environment, each as `NAME=VALUE`.
    pub env: &'static [&'static str],
    /// What it runs, or tries to: other programs, and [plain](PLAIN) files. So those have to be there too.
    pub brings: &'static [&'static str],
    pub files: Files,
    pub input: Input,
    pub form: Form,
}
/// What a program finds in its file system.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Files {
    /// It doesn't ask. On carrick it has no image, so it can't open anything. On Linux all our programs are there, and what Docker adds.
    #[default]
    NotAsked,
    /// Itself, all of this image, and what Docker adds. The machine has a name too.
    Of(Image),
}
impl Files {
    /// The image that a case runs in as long as its slice is early. On real Linux each of them has one.
    pub fn image(self) -> Image {
        match self {
            Files::NotAsked => Image::Small,
            Files::Of(image) => image,
        }
    }
}
/// What a program finds on its descriptor 0.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Input {
    /// The null device.
    #[default]
    Nothing,
    /// So many bytes through a pipe, and then the end. Each byte is its place modulo 251, which is a prime. So one that is lost,
    /// doubled or moved shows, also if a whole page or a whole ring is.
    Counted(u32),
    /// Whoever runs it answers each of its lines `more N` with so many letters, and closes it after the line `the end`.
    Letters,
    /// A batch of generated call sequences for `play` (#5193): `count` seeds starting at `first`.
    Sequences { first: u64, count: u16 },
}
impl Input {
    pub fn bytes(self) -> Option<Vec<u8>> {
        match self {
            Input::Nothing | Input::Letters => None,
            Input::Counted(count) => Some((0..=250).cycle().take(count as usize).collect()),
            Input::Sequences { first, count } => {
                let arch = TargetArch::host().unwrap_or(TargetArch::X86_64);
                Some(crate::random::encode_batch(first, count, arch))
            }
        }
    }
    pub(crate) fn is_nothing(&self) -> bool {
        *self == Input::Nothing
    }
}
impl Case {
    /// Without arguments or an environment.
    pub const fn plain(program: &'static str) -> Case {
        Case {
            name: program,
            program,
            is_ours: true,
            args: &[],
            env: &[],
            brings: &[],
            files: Files::NotAsked,
            input: Input::Nothing,
            form: Form::First,
        }
    }
    /// The same in another form.
    pub const fn as_a(self, form: Form) -> Case {
        Case { form, ..self }
    }
    /// The same in a child of process 1.
    pub const fn in_a_child(self) -> Case {
        self.as_a(Form::Child)
    }
    /// The case whose record says what this one does. In a child that is the same as in process 1, but for a few. Whether the
    /// child has become the program makes no difference.
    pub fn recorded_as(&self) -> Case {
        let how = |case: &Case| (case.program, case.args, case.env, case.input);
        let mut own = OTHERWISE_IN_A_CHILD.iter();
        let own = own.find(|own| self.form != Form::First && how(own) == how(self));
        own.copied().unwrap_or(self.as_a(Form::First))
    }
    /// The file of the program that process 1 begins as.
    pub fn file(&self, arch: TargetArch) -> io::Result<Vec<u8>> {
        match self.form {
            Form::First => committed_bytes(self.spec(), arch),
            Form::Child => {
                let program = committed_bytes(self.spec(), arch)?;
                let front = committed_bytes(&IN_A_CHILD, arch)?;
                Ok(forms::in_a_child(&program, &front, arch))
            }
            Form::Execed => committed_bytes(&RUNS_IT, arch),
        }
    }
    /// That one's arguments. The first is its path.
    pub fn started(&self) -> Vec<String> {
        self.started_in("/")
    }
    /// The same where our own programs are in this folder. Its name ends with a slash.
    pub fn started_in(&self, ours: &str) -> Vec<String> {
        let folder = if self.is_ours { ours } else { "/" };
        let runs_it = match self.form {
            Form::First | Form::Child => None,
            Form::Execed => Some(RUNS_IT.name),
        };
        let paths = runs_it.into_iter().chain([self.program]);
        let args = self.args.iter().map(|&arg| arg.to_owned());
        paths
            .map(|name| format!("{folder}{name}"))
            .chain(args)
            .collect()
    }
    /// What else has to be there.
    pub fn beside_it(&self) -> impl Iterator<Item = &'static str> {
        let there = self.brings.contains(&self.program);
        let becomes = (self.form == Form::Execed && !there).then_some(self.program);
        self.brings.iter().copied().chain(becomes)
    }
    pub fn spec(&self) -> &'static Spec {
        named(self.program)
    }
    /// The same, or nothing for somebody else's program.
    pub fn ours(&self) -> Option<&'static Spec> {
        self.is_ours.then(|| self.spec())
    }
}
/// A file that isn't one of the programs, for what `execve` refuses. On real Linux it lies beside them.
#[derive(Clone, Copy, Debug)]
pub struct Plain {
    pub name: &'static str,
    /// May anybody run it?
    pub runs: bool,
    pub bytes: &'static [u8],
}
pub const PLAIN: &[Plain] = &[
    Plain {
        name: "no_program",
        runs: true,
        bytes: b"neither a program nor a script\n",
    },
    // It is no program either. So whoever says EACCES hasn't looked into it.
    Plain {
        name: "not_executable",
        runs: false,
        bytes: b"nobody may run this\n",
    },
];
/// What a case [`brings`](Case::brings) by this name: may it be run, and its bytes.
///
/// Bare: a whole file.
pub fn brought(name: &str, arch: TargetArch) -> io::Result<(bool, Vec<u8>)> {
    match PLAIN.iter().find(|plain| plain.name == name) {
        Some(plain) => Ok((plain.runs, plain.bytes.to_vec())),
        None => Ok((true, committed_bytes(named(name), arch)?)),
    }
}
static BY_NAME: LazyLock<BTreeMap<&'static str, &'static Spec>> = LazyLock::new(|| {
    let mut map = BTreeMap::new();
    for spec in all().chain(early::all()) {
        map.entry(spec.name).or_insert(spec);
    }
    map
});
/// The committed program with this name.
pub fn named(name: &str) -> &'static Spec {
    BY_NAME
        .get(name)
        .copied()
        .unwrap_or_else(|| panic!("no program is called {name}"))
}

/// How often a timed program does what it does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rounds(pub u32);
/// How often a timed program starts in one turn, one after the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Starts(pub u32);
/// So many times Docker's time may carrick take for this row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limit(pub u32);
impl Limit {
    /// D7: slices 1 to 4, with two CPUs on each side.
    pub const TWO: Limit = Limit(2);
    /// Slice 5, check 4 (#5400, #5401): with eight CPUs on each side.
    pub const FOUR: Limit = Limit(4);
}
/// A program that `against-docker` times, and how.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timed {
    /// Whoever wants only this one names it so. No two have the same.
    pub name: &'static str,
    pub runs: Runs,
    /// How often. A program without that always does the same.
    pub rounds: Option<Rounds>,
    /// What it has in use before its first round: its other arguments, and only `forks` takes them.
    pub memory: Option<Memory>,
    /// How many MiB it writes to without being told, by its own source. 0 if they are few.
    pub takes: u32,
    /// Its pages in each round, and only `touches_beside` hears of them.
    pub touches: Option<Touches>,
    /// So many pairs of threads wake each other in turn, and only `pairs` hears of them.
    pub pairs: Option<u32>,
    /// So many processes each write and read one byte on a pipe of their own, and only `bytes_alone` hears of them.
    pub alone: Option<u32>,
    /// What its children come beside, and only `forks_busy` hears of it.
    pub beside: Option<Beside>,
    /// What its threads want of each other, and only `contended` and `trees` hear of that.
    pub threads: Option<InTheWay>,
    /// What it waits for in each round, and only `events` hears of that.
    pub events: Option<Events>,
    /// What it does with files in each round, and only `file_rounds` hears of that.
    pub files: Option<FileWork>,
    /// A tree in memory that it finds on both sides, with the same limit. In Docker that is a tmpfs of the host's Linux.
    pub tree: Option<Mounted>,
    pub starts: Starts,
    pub finds: Finds,
    pub limit: Limit,
}
/// What is in the image of a [`Runs::Line`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Finds {
    OnlyItsOwn,
    /// `/lines` too: [`lines`](crate::lines).
    TheLines,
}
/// What `file_rounds` does in each round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileWork {
    /// A hundred files of 1 KiB are made, listed and removed.
    Small,
    /// 64 MiB are written and read in pieces of 64 KiB, and cut off.
    Large,
}
impl FileWork {
    /// All in one argument, with the rounds.
    fn word(self, rounds: &str) -> String {
        let what = match self {
            FileWork::Small if wrong!(SmallFilesAreTimedAsALargeOne) => "large",
            FileWork::Small => "small",
            FileWork::Large => "large",
        };
        format!("{rounds} {what}")
    }
    /// What it writes if all has gone well: with `.` and `..`, a list has 102 names. And 64 MiB are 1,024 pieces.
    pub fn says(self, Rounds(rounds): Rounds) -> String {
        let each = match self {
            FileWork::Small => 102,
            FileWork::Large => 1024,
        };
        format!(
            "rounds: {rounds}\nwhat it has found again: {}\n",
            u64::from(rounds) * each
        )
    }
}
/// A process with one more thread, which is busy with its memory for as long as children come and go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Beside {
    pub child: Child,
    pub busy: Busy,
    /// If there is one, the row times the thread and not the children. So many rounds of its work come before each child, and then both sides do
    /// the same work, however fast their forks are.
    pub every: Option<Rounds>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Child {
    Fork,
    Vfork,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Busy {
    /// It maps a little memory, writes to it and gives it back.
    Maps,
    /// It writes to the same memory, so after a fork that has to be copied.
    Writes,
}
impl Beside {
    /// All in one argument, with the rounds.
    fn word(self, rounds: &str) -> String {
        let child = match self.child {
            Child::Fork => "fork",
            Child::Vfork if wrong!(AVforkIsTimedAsAFork) => "fork",
            Child::Vfork => "vfork",
        };
        let busy = match self.busy {
            Busy::Maps => "maps",
            Busy::Writes => "writes",
        };
        match self.every {
            Some(Rounds(every)) if !wrong!(OnlyTheChildrenAreTimed) => {
                format!("{rounds} {child} {busy} 1 every {every}")
            }
            Some(_) | None => format!("{rounds} {child} {busy} 1"),
        }
    }
    /// What it writes if all has gone well.
    pub fn says(self, Rounds(rounds): Rounds) -> String {
        let (its_rounds, children) = match self.every {
            None => (String::new(), rounds),
            Some(Rounds(every)) => (
                format!("rounds that each thread did: {rounds}\n"),
                rounds / every,
            ),
        };
        format!(
            "{its_rounds}children that came and went: {children}\nthreads that were busy meanwhile: 1\npages that had something else: 0\n"
        )
    }
}
/// New memory that several sides write to at the same time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Touches {
    /// In each round, for all of them together.
    pub mib: u32,
    pub count: u32,
    pub who: Who,
    pub way: Way,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Who {
    Threads,
    Processes,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Way {
    /// From the front, as most programs do. Linux gives huge pages then, if it's set so, and carrick brings many with one fault.
    InOrder,
    /// Each write is a fault of its own, on both sides.
    Apart,
}
impl Touches {
    /// Every one of them is new in each round.
    pub const fn pages(self, Rounds(rounds): Rounds) -> u64 {
        rounds as u64 * self.mib as u64 * 256
    }
    /// What it writes if all of them have done this.
    pub fn says(self, Rounds(rounds): Rounds) -> String {
        let (pages, count) = (self.pages(Rounds(1)), self.count);
        format!(
            "new pages in each round: {pages}\nrounds: {rounds}\nso many have done their share of each: {count}\n"
        )
    }
    /// All in one argument, with the rounds.
    fn word(self, rounds: &str) -> String {
        let Touches {
            mib,
            count,
            who,
            way,
        } = self;
        let mib = if wrong!(HalfOfThePagesWillDo) {
            mib / 2
        } else {
            mib
        };
        let who = match who {
            Who::Threads if wrong!(ThreadsAreTimedAsProcesses) => "processes",
            Who::Threads => "threads",
            Who::Processes => "processes",
        };
        let way = match way {
            Way::InOrder => "in-order",
            Way::Apart => "apart",
        };
        format!("{rounds} {mib} {count} {who} {way}")
    }
}
/// Threads that stand in each other's way in every round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InTheWay {
    /// Each takes the same lock once.
    AtOneLock { count: u32, work: UnderTheLock },
    /// Each builds a tree and frees it, node by node. musl's allocator has one lock for all of them.
    InTheAllocator { count: u32, levels: u32 },
    /// Two threads. One wakes the other in each round, both compute, and the first waits for the second.
    InPhases { work: Pieces, before: BeforeEach },
}
/// How long each of them computes in a round. A piece takes about a microsecond.
///
/// Bare: a count of pieces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pieces(pub u32);
/// What two threads do before each round in which they compute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BeforeEach {
    Nothing,
    /// They wake each other twice, and nobody computes. So whoever goes by the last two rounds is wrong each time.
    TwoShort,
}
/// How much each has to do while it has the lock, and as much again without it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnderTheLock {
    Short,
    Long,
}
impl InTheWay {
    /// All in one argument, with the rounds.
    fn word(self, rounds: &str) -> String {
        match self {
            InTheWay::AtOneLock { count, work } => {
                let count = if wrong!(OneThreadHasTheLock) {
                    1
                } else {
                    count
                };
                let work = match work {
                    UnderTheLock::Short => "short",
                    UnderTheLock::Long => "long",
                };
                if wrong!(ThreadsAreTakenForRounds) {
                    return format!("{count} {rounds} {work}");
                }
                format!("{rounds} {count} {work}")
            }
            InTheWay::InTheAllocator { count, levels } => format!("{count} {levels} {rounds}"),
            InTheWay::InPhases {
                work: Pieces(work),
                before,
            } => match before {
                BeforeEach::Nothing => format!("{rounds} {work}"),
                BeforeEach::TwoShort => format!("{rounds} {work} after-two-short"),
            },
        }
    }
    /// What it writes if all of them have done this.
    pub fn says(self, Rounds(rounds): Rounds) -> String {
        match self {
            InTheWay::AtOneLock { .. } => format!(
                "so often each has had the lock: {rounds}\nthe sum is right: 1\nso often two had it at once: 0\n"
            ),
            InTheWay::InTheAllocator { count, levels } => {
                // Each thread keeps one until its end.
                let kept = if wrong!(TheKeptTreeIsForgotten) { 0 } else { 1 };
                let trees = u64::from(count) * (u64::from(rounds) + kept);
                let nodes = trees * ((1 << levels) - 1);
                format!("threads={count}\nnodes={nodes}\neach_tree_was_whole=true\n")
            }
            InTheWay::InPhases {
                work: Pieces(work), ..
            } => {
                let each = u64::from(rounds) * u64::from(work);
                format!(
                    "rounds with work: {rounds}\npieces of work by the first: {each}\nand by the second: {each}\n"
                )
            }
        }
    }
}
/// What a program waits for, again and again: `programs/events.rs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Events {
    /// A signal with a handler, to and fro between two processes.
    Signals,
    /// An eventfd in a set, to and fro between two threads.
    ASet,
    /// A timer with a descriptor.
    ATimer,
    /// Nothing: it computes, and a signal comes for each millisecond of that.
    CpuTime,
    /// Its own sleep, and another thread computes on the same CPU. The program ties both to that one, by sched_setaffinity(2). So they share it in
    /// Docker as on carrick, and nobody compares who puts a thread on which CPU.
    BesideWork,
    /// The same, but the other thread only looks at a word again and again, so none of its registers ever changes.
    BesideLooks,
    /// The same with a sleep of 200 us. For so long the other thread has turned in its circle when somebody wakes (#5745).
    LongBesideLooks,
}
impl Events {
    /// All in one argument, with the rounds.
    fn word(self, rounds: &str) -> String {
        let what = match self {
            Events::Signals => "signals",
            Events::ASet => "set",
            Events::ATimer => "timer",
            Events::CpuTime => "cpu-time",
            Events::BesideWork if wrong!(ASleepIsTimedAlone) => "set",
            Events::BesideWork => "beside-work",
            Events::BesideLooks => "beside-looks",
            Events::LongBesideLooks => "long-beside-looks",
        };
        format!("{rounds} {what}")
    }
    /// What it writes if all has gone well.
    pub fn says(Rounds(rounds): Rounds) -> String {
        format!("rounds: {rounds}\neach event came as often as it should: 1\n")
    }
}
/// What it runs, in Docker and on carrick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Runs {
    /// One of ours. Its image has nothing else but the programs that it brings, and it hears where those are.
    Ours {
        program: &'static str,
        brings: &'static [&'static str],
    },
    /// This line in the shell of somebody's image, once in each round. If it ends badly even once, so does the shell.
    Line(Official, &'static str),
}
/// Memory that a program writes to before its first round, once to each page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Memory {
    pub mib: u32,
    pub then: Then,
}
impl Memory {
    pub const fn pages(self) -> u32 {
        // Each has 4 KiB.
        self.mib * 256
    }
}
/// What happens to it in each round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Then {
    Nothing,
    /// Once the child has gone, its parent writes to one page.
    Written,
    /// The parent does so while the child lives.
    WrittenBeside,
    /// The child reads one byte of each page.
    Read,
}
impl Then {
    const fn word(self) -> Option<&'static str> {
        match self {
            Then::Nothing => None,
            Then::Written => Some("written"),
            Then::WrittenBeside => Some("written-beside"),
            Then::Read => Some("read"),
        }
    }
}
impl Timed {
    const fn plain(program: &'static str, rounds: Option<Rounds>) -> Timed {
        Timed {
            name: program,
            runs: Runs::Ours {
                program,
                brings: &[],
            },
            rounds,
            memory: None,
            takes: 0,
            touches: None,
            pairs: None,
            alone: None,
            beside: None,
            threads: None,
            events: None,
            files: None,
            tree: None,
            starts: Starts(1),
            finds: Finds::OnlyItsOwn,
            limit: Limit::TWO,
        }
    }
    const fn line(
        name: &'static str,
        image: Official,
        line: &'static str,
        rounds: Rounds,
    ) -> Timed {
        Timed {
            name,
            runs: Runs::Line(image, line),
            rounds: Some(rounds),
            memory: None,
            takes: 0,
            touches: None,
            pairs: None,
            alone: None,
            beside: None,
            threads: None,
            events: None,
            files: None,
            tree: None,
            starts: Starts(1),
            finds: Finds::OnlyItsOwn,
            limit: Limit::TWO,
        }
    }
    const fn forks_with(name: &'static str, mib: u32, then: Then, rounds: Rounds) -> Timed {
        Timed {
            name,
            memory: Some(Memory { mib, then }),
            ..Timed::plain("forks", Some(rounds))
        }
    }
    /// The rounds are for a fast machine, as everywhere here. They are as many for each number of sides, because the pages are too.
    const fn touches(name: &'static str, count: u32, who: Who, way: Way) -> Timed {
        const MIB: u32 = 256;
        let (rounds, takes) = match way {
            Way::InOrder => (Rounds(300), MIB),
            // They want no huge pages, so nobody has to give them any.
            Way::Apart => (Rounds(60), 0),
        };
        Timed {
            name,
            takes,
            touches: Some(Touches {
                mib: MIB,
                count,
                who,
                way,
            }),
            ..Timed::plain("touches_beside", Some(rounds))
        }
    }
    const fn pairs(name: &'static str, pairs: u32) -> Timed {
        Timed {
            name,
            pairs: Some(pairs),
            ..Timed::plain("pairs", Some(Rounds(200_000)))
        }
    }
    const fn alone(name: &'static str, count: u32) -> Timed {
        Timed {
            name,
            alone: Some(count),
            ..Timed::plain("bytes_alone", Some(Rounds(3_000_000)))
        }
    }
    const fn beside(name: &'static str, child: Child, busy: Busy, rounds: Rounds) -> Timed {
        Timed {
            name,
            beside: Some(Beside {
                child,
                busy,
                every: None,
            }),
            ..Timed::plain("forks_busy", Some(rounds))
        }
    }
    /// The same the other way round: what the thread gets done while a child comes each time that it has done so many rounds more.
    const fn beside_forks(name: &'static str, busy: Busy, rounds: Rounds, every: Rounds) -> Timed {
        Timed {
            name,
            beside: Some(Beside {
                child: Child::Fork,
                busy,
                every: Some(every),
            }),
            ..Timed::plain("forks_busy", Some(rounds))
        }
    }
    /// Four, because the slice is about that many. On two CPUs, two of them wait for a CPU too.
    const fn at_one_lock(name: &'static str, work: UnderTheLock, rounds: Rounds) -> Timed {
        Timed {
            name,
            threads: Some(InTheWay::AtOneLock { count: 4, work }),
            ..Timed::plain("contended", Some(rounds))
        }
    }
    /// Two threads that hand each other half of the work.
    const fn in_phases(
        name: &'static str,
        work: Pieces,
        before: BeforeEach,
        rounds: Rounds,
    ) -> Timed {
        Timed {
            name,
            threads: Some(InTheWay::InPhases { work, before }),
            ..Timed::plain("phases", Some(rounds))
        }
    }
    /// Something happens again and again, and somebody waits for it.
    const fn events(name: &'static str, what: Events, rounds: Rounds) -> Timed {
        Timed {
            name,
            events: Some(what),
            ..Timed::plain("events", Some(rounds))
        }
    }
    /// It works with files in [`THE_TREE`].
    const fn with_files(name: &'static str, files: FileWork, rounds: Rounds) -> Timed {
        Timed {
            name,
            files: Some(files),
            tree: Some(THE_TREE),
            limit: Limit::FOUR,
            ..Timed::plain("file_rounds", Some(rounds))
        }
    }
    /// How many MiB it has in use, whoever has said so.
    pub fn in_use(&self) -> u32 {
        let takes = if wrong!(NobodyKnowsWhatItTakes) {
            0
        } else {
            self.takes
        };
        self.memory.map_or(takes, |memory| memory.mib)
    }
    /// Its program, if that is one of ours.
    pub fn ours(&self) -> Option<&'static Spec> {
        match self.runs {
            Runs::Ours { program, .. } => Some(named(program)),
            Runs::Line(..) => None,
        }
    }
    /// All that lies in its image of ours.
    pub fn files(&self) -> Vec<&'static Spec> {
        let brings = match self.runs {
            Runs::Ours { brings, .. } => brings,
            Runs::Line(..) => &[],
        };
        let brings = brings.iter().map(|&name| named(name));
        self.ours().into_iter().chain(brings).collect()
    }
    /// The path of its program, and what stands behind that, in Docker and on carrick.
    pub fn words(&self) -> Vec<String> {
        let (path, line) = match self.runs {
            Runs::Ours { program, .. } => (format!("/{program}"), None),
            Runs::Line(_, line) => ("/bin/sh".to_owned(), Some(line)),
        };
        let line = line.map(|line| {
            let or_ends = if wrong!(ABadRoundIsTimed) {
                ""
            } else {
                " || exit 1"
            };
            let round = format!("{line}{or_ends}; i=$((i + 1))");
            let all = format!("i=0; while [ $i -lt $1 ]; do {round}; done; echo $i rounds");
            ["-c".to_owned(), all, "sh".to_owned()]
        });
        let args = line.into_iter().flatten().chain(self.args());
        [path].into_iter().chain(args).collect()
    }
    /// What it hears of its rounds, and of whatever it needs for them.
    pub fn args(&self) -> Vec<String> {
        let rounds = self.rounds.map(|Rounds(rounds)| rounds.to_string());
        let rest = (self.pairs, self.alone, self.beside, self.threads);
        let events = self.events.zip(rounds.as_deref());
        let events = events.map(|(events, rounds)| events.word(rounds));
        let others = |rounds: String| match (self.touches, rest) {
            (Some(touches), _) => touches.word(&rounds),
            (None, (Some(pairs), _, _, _)) => format!("{rounds} {pairs}"),
            (None, (None, Some(alone), _, _)) => format!("{rounds} {alone}"),
            (None, (None, None, Some(beside), _)) => beside.word(&rounds),
            (None, (None, None, None, Some(threads))) => threads.word(&rounds),
            (None, (None, None, None, None)) => rounds,
        };
        let files = self.files.zip(rounds.as_deref());
        let files = files.map(|(files, rounds)| files.word(rounds));
        let rounds = events.or(files).or_else(|| rounds.map(others));
        let brings = match self.runs {
            Runs::Ours { brings, .. } => brings,
            Runs::Line(..) => &[],
        };
        let brings = brings.iter().map(|name| format!("/{name}"));
        let memory = self.memory.filter(|_| !wrong!(NobodyAsksForTheMemory));
        let mib = memory.map(|memory| memory.mib.to_string());
        let then = memory.and_then(|memory| memory.then.word());
        let then = then.map(str::to_owned);
        let rounds = rounds.into_iter().chain(brings);
        rounds.chain(mib).chain(then).collect()
    }
    /// The same without a round, if it has much memory: it starts, writes to all of that for the first time, and ends. That is over at
    /// once. So a turn has as many starts as write to 30 GiB in all, which takes Docker more than a second: 20 GiB were
    /// there in 0.94 on one of GitHub's machines. 1 MiB is there as fast as the program starts, so nobody could tell that by itself.
    pub fn first_touch(&self) -> Option<Timed> {
        let none = Rounds(if wrong!(TheFirstTouchForksToo) { 1 } else { 0 });
        let memory = self.memory.filter(|memory| memory.mib >= HUGE_FROM)?;
        let starts = if wrong!(OneStartIsATurn) {
            1
        } else {
            Timed::IN_A_TURN / memory.mib
        };
        Some(Timed {
            rounds: Some(none),
            starts: Starts(starts),
            ..*self
        })
    }
    /// In MiB.
    const IN_A_TURN: u32 = 30 << 10;
}
/// What `forks` writes if it has done all of this.
pub fn forks_says(rounds: u32, memory: Memory) -> String {
    let pages = memory.pages();
    let (again, read) = match memory.then {
        Then::Nothing => (0, None),
        Then::Written | Then::WrittenBeside => (rounds, None),
        Then::Read => (0, Some(rounds * pages)),
    };
    let read = read.map(|read| format!("pages that its children have read: {read}\n"));
    format!(
        "children that came and went: {rounds}\nwrites that its pages have seen: {}\n{}",
        pages + again,
        read.unwrap_or_default()
    )
}
/// What slice 5 brings, each with the name of its case in `facts/events.rs`. Those that run on carrick already stand in [`TIMED`] too, and a test
/// asks for the others as soon as theirs do.
const EVENTS: [Timed; 7] = [
    Timed::events("events-signals", Events::Signals, Rounds(100_000)),
    Timed::events("events-set", Events::ASet, Rounds(150_000)),
    Timed::events("events-timer", Events::ATimer, Rounds(80_000)),
    Timed::events("events-cpu-time", Events::CpuTime, Rounds(2_500)),
    // A short sleep on a CPU where another thread computes (#5745). Both are tied to it, on each side.
    Timed::events("events-beside-work", Events::BesideWork, Rounds(25_000)),
    Timed::events("events-beside-looks", Events::BesideLooks, Rounds(25_000)),
    Timed::events(
        "events-long-beside-looks",
        Events::LongBesideLooks,
        Rounds(8_000),
    ),
];
/// Two of slice 1, those of slice 2, four of slice 3, and those of slices 4 and 5 at the end. In Docker each of them has to take a second at least, on every machine that we time.
///
/// #4800 is about a fork of a program that has much memory in use, so `forks` is here with that too. Its rounds are for a fast
/// machine whose Linux uses huge pages. Without them each fork takes 20 times as long there, and is no measure anyway:
/// `times::has_small_pages`.
pub const TIMED: &[Timed] = &[
    Timed::plain("calls", None),
    Timed::plain("lines", None),
    Timed::plain("forks", Some(Rounds(45_000))),
    Timed::forks_with("forks-1-mib", 1, Then::Nothing, Rounds(45_000)),
    Timed::forks_with("forks-64-mib", 64, Then::Nothing, Rounds(20_000)),
    Timed::forks_with("forks-64-mib-written", 64, Then::Written, Rounds(20_000)),
    // Linux splits its huge pages for this, so it needs 15 times as long for each fork.
    Timed::forks_with(
        "forks-64-mib-written-beside",
        64,
        Then::WrittenBeside,
        Rounds(3_000),
    ),
    Timed::forks_with("forks-512-mib", 512, Then::Nothing, Rounds(6_000)),
    Timed::plain("pingpong", Some(Rounds(300_000))),
    Timed {
        takes: 64,
        ..Timed::plain("rewrite", Some(Rounds(100)))
    },
    Timed::forks_with("forks-64-mib-read", 64, Then::Read, Rounds(8_000)),
    // Our smallest program: its whole start, and next to nothing else.
    Timed {
        name: "starts",
        runs: Runs::Ours {
            program: "starts",
            brings: &["nothing"],
        },
        ..Timed::plain("starts", Some(Rounds(8_000)))
    },
    // An ordinary program, with somebody else's loader and library.
    Timed::line("debian-true", Official::Debian, "/bin/true", Rounds(3_000)),
    // What slice 3 is about.
    Timed::line(
        "debian-pipeline",
        Official::Debian,
        "seq 1000 | sort -rn | head -3",
        Rounds(1_000),
    ),
    Timed::line(
        "alpine-pipeline",
        Official::Alpine,
        "seq 1000 | sort -rn | head -3",
        Rounds(1_000),
    ),
    // What slice 4 brings: a process with threads has children too. In the old carrick a `vfork` beside busy threads took 600 times as long
    // as on Linux (#3275). Each side has a CPU for each of the two threads.
    Timed::beside("forks-beside-maps", Child::Fork, Busy::Maps, Rounds(30_000)),
    Timed::beside(
        "forks-beside-writes",
        Child::Fork,
        Busy::Writes,
        Rounds(30_000),
    ),
    Timed::beside(
        "vforks-beside-maps",
        Child::Vfork,
        Busy::Maps,
        Rounds(60_000),
    ),
    Timed::beside(
        "vforks-beside-writes",
        Child::Vfork,
        Busy::Writes,
        Rounds(100_000),
    ),
    // None of these four says what the thread gets done meanwhile. Beside forks, one that writes got far less done than on Linux (#5243).
    Timed::beside_forks(
        "writes-beside-forks",
        Busy::Writes,
        Rounds(2_000_000),
        Rounds(300),
    ),
    // What slice 4 is about: threads that want the same thing. A lock that is taken again at once, and one that is worth a wait.
    Timed::at_one_lock("contended", UnderTheLock::Short, Rounds(6_000_000)),
    Timed::at_one_lock("contended-long", UnderTheLock::Long, Rounds(400_000)),
    Timed {
        threads: Some(InTheWay::InTheAllocator {
            count: 4,
            levels: 16,
        }),
        ..Timed::plain("trees", Some(Rounds(120)))
    },
    // Work that is handed out has to begin at once, though whoever wakes a thread often sleeps soon after that (#5236). What it may lose
    // stands beside the program: `facts/phases.rs`.
    Timed::in_phases("phases-20", Pieces(20), BeforeEach::Nothing, Rounds(60_000)),
    Timed::in_phases(
        "phases-100",
        Pieces(100),
        BeforeEach::Nothing,
        Rounds(15_000),
    ),
    Timed::in_phases(
        "phases-500",
        Pieces(500),
        BeforeEach::Nothing,
        Rounds(3_000),
    ),
    // The worst that we could think of for a guess.
    Timed::in_phases(
        "phases-change",
        Pieces(300),
        BeforeEach::TwoShort,
        Rounds(5_000),
    ),
    // What slice 5 brings: programs that wait for events.
    EVENTS[0],
    EVENTS[1],
    EVENTS[2],
    EVENTS[3],
    EVENTS[4],
    EVENTS[5],
    EVENTS[6],
    // And an ordinary program with four threads. On carrick each start is on a machine of its own, so each reads the file for the first time.
    // In Docker only the very first one does.
    // There are two in a turn, because one takes less than a second on some of GitHub's machines. More rounds in one start would not do:
    // from the second on, the file is there already.
    Timed {
        takes: 460,
        finds: Finds::TheLines,
        starts: Starts(2),
        ..Timed::line(
            "debian-sort",
            Official::Debian,
            "sort --parallel=4 -S 600M /lines >/dev/null",
            Rounds(1),
        )
    },
];
/// What slice 5 closes with on 8 CPUs (#5400 check 4, #5401): eight independent processes or shells at once, each under four times Docker's time.
pub const TIMED_EIGHT: &[Timed] = &[
    // Eight processes each write and read one byte on a pipe of their own, with no sleep or wake between them, to measure 8-way contention on the kernel's lock.
    Timed {
        limit: Limit::FOUR,
        ..Timed::alone("bytes-8-alone", 8)
    },
    // Eight Alpine shells each run 200 command substitutions in parallel, checking every result, child exit, and the total count (1,600), to measure 8-way fork/pipe/exit contention.
    Timed {
        limit: Limit::FOUR,
        ..Timed::line(
            "shells-8",
            Official::Alpine,
            "out=$(pids=\"\"; for k in 1 2 3 4 5 6 7 8; do (j=0; while [ $j -lt 200 ]; do x=$(echo $j); [ \"$x\" = \"$j\" ] || exit 1; j=$((j + 1)); done; echo $j) & pids=\"$pids $!\"; done; for p in $pids; do wait $p || exit 1; done) && s=0 && for n in $out; do s=$((s + n)); done && echo \"shells-8: $s\"",
            Rounds(10),
        )
    },
    // Eight Alpine readers each hash `/etc/alpine-release` 500 times per iteration in parallel, checking every non-empty digest, child exit, and total hashes (80,000), to measure 8-way file-read contention.
    Timed {
        limit: Limit::FOUR,
        ..Timed::line(
            "reads-8",
            Official::Alpine,
            "want=$(md5sum /etc/alpine-release) && [ \"${want%% *}\" != \"d41d8cd98f00b204e9800998ecf8427e\" ] && l=\"\" && j=0 && while [ $j -lt 500 ]; do l=\"$l /etc/alpine-release\"; j=$((j + 1)); done && out=$(pids=\"\"; for k in 1 2 3 4 5 6 7 8; do (j=0; while [ $j -lt 20 ]; do [ \"$(md5sum $l | uniq -c)\" = \"    500 $want\" ] || exit 1; j=$((j + 1)); done; echo $((j * 500))) & pids=\"$pids $!\"; done; for p in $pids; do wait $p || exit 1; done) && s=0 && for n in $out; do s=$((s + n)); done && echo \"reads-8: $s\"",
            Rounds(10),
        )
    },
    // Eight Alpine three-stage pipelines (`seq 1000 | sort -rn | awk ...`) run 20 iterations in parallel, checking all 1,000 sorted lines, child exits, and total lines (160,000), to measure 8-way pipeline contention.
    Timed {
        limit: Limit::FOUR,
        ..Timed::line(
            "pipelines-8",
            Official::Alpine,
            "out=$(pids=\"\"; for k in 1 2 3 4 5 6 7 8; do (j=0; while [ $j -lt 20 ]; do [ \"$(seq 1000 | sort -rn | awk 'NR==1{a=$1} {t+=$1} END{print NR, a, $1, t}')\" = \"1000 1000 1 500500\" ] || exit 1; j=$((j + 1)); done; echo $((j * 1000))) & pids=\"$pids $!\"; done; for p in $pids; do wait $p || exit 1; done) && s=0 && for n in $out; do s=$((s + n)); done && echo \"pipelines-8: $s\"",
            Rounds(10),
        )
    },
];
/// Where the programs of [`TIMED_FILES`] work.
const THE_TREE: Mounted = Mounted::new("/tmp", Mib(128));
/// What slice 6 is compared with Docker by: programs that work with files in memory. Twice Docker's time is the goal. One that takes more than four
/// times as long gets an issue with its number, and keeps no slice open (CHARTER.md, point 12). **Docker's side has a tmpfs of the host's Linux
/// there,** with the same limit as ours.
pub const TIMED_FILES: &[Timed] = &[
    Timed::with_files("files-small", FileWork::Small, Rounds(3_000)),
    Timed::with_files("files-large", FileWork::Large, Rounds(60)),
    // Debian's own `tar`, with more than five hundred files, folders and links: the time zones in Debian's image. The first round packs them. Each round unpacks them, and
    // compares what is there with the image: each name, its size, its rights and where a link leads.
    Timed {
        tree: Some(THE_TREE),
        limit: Limit::FOUR,
        ..Timed::line("debian-unpack", Official::Debian, UNPACKS, Rounds(30))
    },
];
/// A folder's size is the file system's own business, so nobody compares that.
const UNPACKS: &str = "lists() { (cd \"$1\" && find . -type d -printf '%P %m\\n' -o -printf '%P %m %s %l\\n' | sort); } && { [ -e /tmp/all.tar ] || { tar -cf /tmp/all.tar -C /usr/share/zoneinfo . && lists /usr/share/zoneinfo >/tmp/want && [ $(wc -l </tmp/want) -gt 500 ]; }; } && mkdir /tmp/new && tar -xf /tmp/all.tar -C /tmp/new && lists /tmp/new | cmp - /tmp/want && rm -r /tmp/new";
/// What `against-docker` times only for whoever names it: what a new page costs, with 1, 2, 4 and 8 sides at once. None of them says
/// whether a slice may close, because no program only touches pages. `docs/design/SLICE4.md`, section 4, says which numbers are good
/// enough, and said so before anybody had measured any.
///
/// Those with threads need slice 4. Processes stand in for them until then: they share the kernel's lock and its frames, and each has
/// a list of mappings of its own.
pub const MEASURED: &[Timed] = &[
    Timed::touches("touches-1", 1, Who::Threads, Way::InOrder),
    Timed::touches("touches-2", 2, Who::Threads, Way::InOrder),
    Timed::touches("touches-4", 4, Who::Threads, Way::InOrder),
    Timed::touches("touches-8", 8, Who::Threads, Way::InOrder),
    Timed::touches("touches-1-apart", 1, Who::Threads, Way::Apart),
    Timed::touches("touches-2-apart", 2, Who::Threads, Way::Apart),
    Timed::touches("touches-4-apart", 4, Who::Threads, Way::Apart),
    Timed::touches("touches-8-apart", 8, Who::Threads, Way::Apart),
    Timed::touches("touches-2-processes", 2, Who::Processes, Way::InOrder),
    Timed::touches("touches-4-processes", 4, Who::Processes, Way::InOrder),
    Timed::touches("touches-8-processes", 8, Who::Processes, Way::InOrder),
    Timed::touches("touches-2-processes-apart", 2, Who::Processes, Way::Apart),
    Timed::touches("touches-4-processes-apart", 4, Who::Processes, Way::Apart),
    Timed::touches("touches-8-processes-apart", 8, Who::Processes, Way::Apart),
    Timed::pairs("pairs-1", 1),
    Timed::pairs("pairs-4", 4),
];
/// What `bytes_alone` writes if all of its processes have finished these rounds.
pub fn bytes_alone_says(Rounds(rounds): Rounds, procs: u32) -> String {
    format!("processes that finished: {procs}\nbytes per process: {rounds}\n")
}
/// What `pairs` writes if all of its pairs have finished these rounds.
pub fn pairs_says(Rounds(rounds): Rounds, pairs: u32) -> String {
    format!(
        "so often each has given it to the other one: {rounds}\nso many pairs: {pairs}\n  and in so many of them the sum is right: {pairs}\n"
    )
}
/// Those that a slice wants timed and that carrick can't run yet, with what each lacks. The slice can't close before they are
/// timed too. `tests/ladder.rs` notices once one lacks nothing any more: then it moves up to [`TIMED`]. Slice 2 has none left.
pub const NOT_TIMED_YET: &[(&str, &str)] = &[];

/// What carrick has to do on this CPU as real Linux does it: the cases of slice 2, and since all of its calls are there, of slice 3.
pub fn slice_2(arch: TargetArch) -> impl Iterator<Item = &'static Case> {
    let forgotten = |case: &Case| match case.program {
        "pidnsroot" => wrong!(ListForgetsOne),
        "getppid" => wrong!(AProgramHasNoCase),
        _ => false,
    };
    let cases = SLICE_2.iter().filter(move |case| !forgotten(case));
    cases.filter(move |case| case.spec().is_for(arch))
}
/// Every case that must pass and has a record.
pub fn recorded(arch: TargetArch) -> impl Iterator<Item = Case> {
    let first = LINUX.iter().map(|spec| Case::plain(spec.name));
    let depends_on_the_cpu = move |case: &Case| arch == TargetArch::X86_64 && case.name == "limits";
    let first = first.filter(move |case| !depends_on_the_cpu(case));
    first.chain(slice_2(arch).chain(otherwise_in_a_child(arch)).copied())
}
/// All that `tests/native.rs` asks real Linux about, but for a child of process 1, which has a test of its own there. Each case as
/// process 1, and each of slice 2 once more after an `execve`: that one says what a child says that was the program from its start.
/// Whoever asks leaves out what a direct run has [asked already](crate::directly::is_asked_already).
pub fn asked_of_linux(arch: TargetArch) -> Vec<Case> {
    let first = |case: &Case| case.form == Form::First;
    let mut cases: Vec<_> = recorded(arch).filter(first).collect();
    if arch == TargetArch::X86_64 {
        cases.push(Case::plain("limits"))
    }
    if !wrong!(NobodyAsksAfterAnExec) {
        cases.extend(slice_2(arch).map(|case| case.as_a(Form::Execed)))
    }
    cases
}
static SLICE_2: LazyLock<Vec<Case>> = LazyLock::new(|| {
    let its = facts::programs().filter(|program| program.origin != facts::Origin::SliceOne);
    let due = its
        .flat_map(|program| program.cases)
        .filter(|facts| facts.is_due());
    due.map(|facts| facts.case).collect()
});

/// Where a case lacks something. In a child it may stop before it gets there, and a call may have come to one CPU first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lacks {
    Everywhere,
    /// Only in this form, on both CPUs.
    As(Form),
    /// Only on this CPU, in every form.
    On(TargetArch),
}
impl Lacks {
    fn is_so(self, arch: TargetArch, form: Form) -> bool {
        match self {
            Lacks::Everywhere => true,
            _ if wrong!(OnePlaceIsEverywhere) => true,
            Lacks::As(its) => its == form,
            Lacks::On(its) => its == arch,
        }
    }
}
/// Cases that must pass, and ask for something that nobody has written. `every_form_of_every_program` wants exactly these. So
/// whoever writes the last call that one of them lacks takes it off here, and then it can't fall back unnoticed. If it lacks
/// something in one form or on one CPU only, it says so here. A slice closes when none of its own is left.
pub fn unfinished(arch: TargetArch, form: Form) -> impl Iterator<Item = &'static str> {
    let stays = wrong!(AFinishedOneStaysListed).then_some("forks");
    let names = slice_2(arch).map(|case| case.name);
    names.filter(move |name| lacks(&UNFINISHED, name, arch, form) || stays == Some(*name))
}
/// What became of a case.
pub enum Did {
    /// The same as on real Linux.
    TheSame,
    /// Something else, though nothing that it asked for is missing. Or it has broken its machine, or never ended.
    Otherwise(String),
    /// It has asked for something that nobody has written, and that it needs.
    Unwritten,
}
/// All that is wrong with them at once, so that nothing hides anything else. `listed` has to name exactly those that lack something.
/// A program that had all that it asked for still has it, and one that has it now leaves the list, or nobody would notice if it lost
/// it again.
pub fn findings(all: &[(&'static str, Did)], listed: &BTreeSet<&str>) -> Vec<String> {
    let mut findings = Vec::new();
    for (name, did) in all {
        match (did, listed.contains(name)) {
            (Did::Otherwise(how), _) => findings.push(format!("{name}: {how}")),
            (Did::Unwritten, false) => {
                findings.push(format!("{name}: unwritten calls, and not on `UNFINISHED`"))
            }
            (Did::TheSame, true) => findings.push(format!(
                "{name}: one of those that have all that they ask for, so take it off `UNFINISHED`"
            )),
            (Did::Unwritten, true) | (Did::TheSame, false) => {}
        }
    }
    if wrong!(OneFindingHidesTheOthers) {
        findings.truncate(1)
    }
    findings
}
/// Cases that make a call that nobody has written, and say the same without it. And where they do, and how often they make it. Whoever
/// writes that call takes the case off here.
static DOES_WITHOUT: LazyLock<Vec<(&str, Lacks, u64)>> = LazyLock::new(|| {
    let without = facts::each(|facts| facts.does_without);
    without
        .into_iter()
        .map(|(name, its)| (name, its.place, its.calls))
        .collect()
});
/// How many calls that nobody has written this case makes in its form, and still says what it says on Linux.
pub fn does_without(case: &Case, arch: TargetArch) -> u64 {
    let its =
        |(name, place, _): &&(&str, Lacks, u64)| *name == case.name && place.is_so(arch, case.form);
    DOES_WITHOUT
        .iter()
        .find(its)
        .map_or(0, |(.., calls)| *calls)
}
/// Those whose machine may have only one CPU.
pub static ON_ONE: LazyLock<Vec<&str>> =
    LazyLock::new(|| facts::names(|its| matches!(its.cpus, facts::Cpus::One(_))));
fn lacks(list: &[(&str, Lacks)], name: &str, arch: TargetArch, form: Form) -> bool {
    let its = |(one, place): &(&str, Lacks)| *one == name && place.is_so(arch, form);
    list.iter().any(its)
}
static UNFINISHED: LazyLock<Vec<(&str, Lacks)>> =
    LazyLock::new(|| facts::each(|facts| facts.lacks.map(|its| its.place)));
/// The cases that must pass and to which real Linux says something else on arm64.
pub fn cpus_differ() -> Vec<&'static str> {
    facts::names(|facts| facts.is_due() && facts.otherwise_on_arm64.is_some())
}

/// Cases of slice 2 that say something else in a child of process 1, because they ask for what only process 1 has: signals from
/// inside its container don't end it, it inherits orphans, it has no parent, and it can't have a sibling. Each has a record of
/// its own for that. `after_echild`, `another`, `groups`, `regroup`, `packs`, `strikes`, `targets` and `wait4 last-signals` do nothing there but say
/// that they have to be process 1.
pub fn otherwise_in_a_child(arch: TargetArch) -> impl Iterator<Item = &'static Case> {
    let cases = OTHERWISE_IN_A_CHILD.iter();
    cases.filter(move |case| case.spec().is_for(arch))
}
static OTHERWISE_IN_A_CHILD: LazyLock<Vec<Case>> = LazyLock::new(|| {
    // Nobody asks about a case in a child before it's due: `ask::in_a_child`.
    let its = facts::cases().filter(|facts| facts.is_due() && facts.otherwise_in_a_child.is_some());
    let in_a_child = its.map(|facts| Case {
        name: format!("{}-in-a-child", facts.case.name).leak(),
        brings: &[],
        ..facts.case.in_a_child()
    });
    in_a_child.collect()
});

#[derive(Debug)]
pub enum BuildError {
    Io(io::Error),
    Compile {
        program: &'static str,
        arch: TargetArch,
        stderr: String,
    },
    BadFlatCode {
        program: &'static str,
        arch: TargetArch,
        reason: String,
    },
    /// It names a file of whoever has built it, so nobody else gets the same bytes.
    NamesItsBuilder {
        program: &'static str,
        arch: TargetArch,
    },
}

impl From<io::Error> for BuildError {
    fn from(err: io::Error) -> Self {
        BuildError::Io(err)
    }
}

pub fn programs_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("programs")
}

/// The files that programs from the manual pages have in common: `shared.rs` for all of them, and one more for each group that needs it,
/// such as `shared_signals.rs`. A program's bytes say in which line something stands. So a line that comes in above it changes them, and
/// then their records count no longer. Two branches that both add to the end of a file do that to each other. So a new group begins a file
/// of its own.
fn shared_files() -> io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(programs_dir())? {
        let name = PathBuf::from(entry?.file_name());
        let is_shared = name.to_str().is_some_and(|name| name.starts_with("shared"));
        if is_shared && name.extension().is_some_and(|kind| kind == "rs") {
            files.push(name)
        }
    }
    Ok(files)
}
pub fn source_path(spec: &Spec) -> PathBuf {
    match spec.kind {
        ProgramKind::Linux | ProgramKind::Toy | ProgramKind::ToyWithAClock | ProgramKind::Front => {
            programs_dir().join(format!("{}.rs", spec.name))
        }
        ProgramKind::Std(_) => std_dir().join(format!("src/bin/{}.rs", spec.name)),
    }
}
/// The package of the programs with the standard library.
fn std_dir() -> PathBuf {
    programs_dir().join("std")
}

/// Our programs that real Linux is never asked about, on no machine, and why. They have no facts that could say so.
const NEVER_ON_LINUX: &[(&str, &str)] = &[
    (TAKES.name, "it takes all the memory of its machine"),
    (ANY_CALLS.name, "its calls may do anything to their machine"),
];
/// What starts this program on this very machine's Linux, without a container. **Nobody else gives anybody the file of one,** so nobody starts
/// one without this question: may it run here? Only [GitHub's machines](directly::is_possible) do that (AGENTS.md), and even there not a program
/// that could touch its machine. Whoever hears no asks Docker, or says that nothing was checked: [`NotHere::says_so`].
pub fn starts_here(spec: &Spec, arch: TargetArch) -> Result<Command, NotHere> {
    if let Some((_, why)) = NEVER_ON_LINUX.iter().find(|(its, _)| *its == spec.name) {
        return Err(NotHere(format!(
            "{} never runs on real Linux: {why}",
            spec.name
        )));
    }
    let never = facts::cases()
        .filter(|its| {
            let name = if wrong!(ACaseHidesItsProgram) {
                its.case.name
            } else {
                its.case.program
            };
            its.case.is_ours && name == spec.name
        })
        .find_map(|its| {
            its.container
                .filter(|why| matches!(why, Container::Never(_)))
        });
    if let Some(why) = never {
        return Err(NotHere(format!(
            "{} never runs without a container: {}",
            spec.name,
            why.why()
        )));
    }
    if spec.kind != ProgramKind::Linux {
        return Err(NotHere(format!(
            "Linux can't start the file of {}",
            spec.name
        )));
    }
    // The last question, so that whatever is about the program itself is said on any machine.
    if !directly::is_possible() && !wrong!(AnybodyStartsAProgram) {
        return Err(NotHere(
            "only GitHub's machines run a program without a container".to_owned(),
        ));
    }
    Ok(Command::new(committed_path(spec, arch)))
}
/// Why a program doesn't run on this machine's Linux.
#[derive(Debug)]
pub struct NotHere(String);
impl NotHere {
    /// For a check that needs exactly that, and is left out now. Everybody hears it at once, also of a test that is green.
    pub fn says_so(&self, what: &str) {
        if !wrong!(NobodyHearsWhatIsLeftOut) {
            say_now(&format!("NOT CHECKED: {what}, because {self}"))
        }
    }
}
impl fmt::Display for NotHere {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
/// The file of the starter that `on-linux` puts into an image. It asks by itself whether it may run.
pub(crate) fn starters_file(arch: TargetArch) -> PathBuf {
    committed_path(&RUNS_IT, arch)
}
/// The committed file that has it.
fn committed_path(spec: &Spec, arch: TargetArch) -> PathBuf {
    let file = match spec.kind {
        ProgramKind::Linux => format!("{}.{}", spec.name, arch.name()),
        ProgramKind::Std(Archive(archive)) => format!("{archive}.{}.tar.xz", arch.name()),
        ProgramKind::Toy | ProgramKind::ToyWithAClock | ProgramKind::Front => {
            format!("{}.{}.bin", spec.name, arch.name())
        }
    };
    programs_dir().join(file)
}

pub fn committed_bytes(spec: &Spec, arch: TargetArch) -> io::Result<Vec<u8>> {
    let path = committed_path(spec, arch);
    match spec.kind {
        ProgramKind::Linux | ProgramKind::Toy | ProgramKind::ToyWithAClock | ProgramKind::Front => {
            fs::read(path)
        }
        ProgramKind::Std(_) => {
            let mut tar = Command::new("tar");
            tar.args(["--extract", "--to-stdout", "--file"]);
            let ran = tar.arg(path).arg(spec.name).output()?;
            if !ran.status.success() {
                let why = String::from_utf8_lossy(&ran.stderr);
                return Err(io::Error::other(format!("{tar:?}: {}: {why}", ran.status)));
            }
            Ok(ran.stdout)
        }
    }
}

/// Compiles `spec` for `arch` inside `work_dir` and returns the exact bytes that are committed.
///
/// The source is copied into `work_dir` and compiled by relative file name so no checkout path can
/// leak into panic location strings. A Linux program gets a folder of its own there, with every `shared*.rs` beside it. Toy programs are linked flat with `--oformat=binary` at two
/// image bases to verify they are position-independent and fit in [`MAX_CODE`] bytes.
///
/// The first program of an archive builds all of them, and the others find theirs.
pub fn build(spec: &Spec, arch: TargetArch, work_dir: &Path) -> Result<Vec<u8>, BuildError> {
    match spec.kind {
        ProgramKind::Linux => {
            let folder = work_dir.join(format!("{}.{}", spec.name, arch.name()));
            fs::create_dir_all(&folder)?;
            let source = format!("{}.rs", spec.name);
            for file in shared_files()?.into_iter().chain([PathBuf::from(&source)]) {
                fs::copy(programs_dir().join(&file), folder.join(&file))?;
            }
            compile(spec, arch, &folder, &source, "0x400000", false)
        }
        ProgramKind::Std(_) => {
            let target = work_dir.join("std");
            let rustc = rustc_program();
            let toolchain = std::env::var_os("RUSTUP_TOOLCHAIN");
            let mut cargo = pinned(Command::new("cargo"), toolchain.as_deref());
            cargo
                .current_dir(std_dir())
                .env("RUSTC", rustc)
                // The package says itself what it needs.
                .env_remove("RUSTFLAGS")
                .env_remove("CARGO_ENCODED_RUSTFLAGS")
                .args(["build", "--locked", "--release", "--target", arch.musl()])
                .arg("--target-dir")
                .arg(&target);
            let same = |one: &&Spec| one.kind == spec.kind && one.is_for(arch);
            for one in all().chain(early::all()).filter(same) {
                cargo.args(["--bin", one.name]);
            }
            let ran = cargo.output()?;
            if !ran.status.success() {
                return Err(BuildError::Compile {
                    program: spec.name,
                    arch,
                    stderr: String::from_utf8_lossy(&ran.stderr).into_owned(),
                });
            }
            let built = fs::read(target.join(arch.musl()).join("release").join(spec.name))?;
            if names_its_builder(&built) {
                return Err(BuildError::NamesItsBuilder {
                    program: spec.name,
                    arch,
                });
            }
            Ok(built)
        }
        ProgramKind::Toy | ProgramKind::ToyWithAClock | ProgramKind::Front => {
            let file_name = format!("{}.rs", spec.name);
            fs::copy(source_path(spec), work_dir.join(&file_name))?;
            let at_4m = compile(spec, arch, work_dir, &file_name, "0x400000", true)?;
            if at_4m.len() > MAX_CODE {
                return Err(BuildError::BadFlatCode {
                    program: spec.name,
                    arch,
                    reason: format!("flat toy code is {} bytes (max {MAX_CODE})", at_4m.len()),
                });
            }
            let at_8m = compile(spec, arch, work_dir, &file_name, "0x800000", true)?;
            if at_4m != at_8m {
                return Err(BuildError::BadFlatCode {
                    program: spec.name,
                    arch,
                    reason: "toy code differs between image bases (not position-independent)"
                        .into(),
                });
            }
            Ok(at_4m)
        }
    }
}

/// A function of a crate that we depend on, such as `libc::FD_SET`, has its own file in its words for a panic, and that stands in Cargo's folder of whoever
/// builds. The standard library's files have the same names everywhere.
fn names_its_builder(program: &[u8]) -> bool {
    const IN_CARGOS_FOLDER: &[u8] = b"/registry/src/";
    (program.windows(IN_CARGOS_FOLDER.len())).any(|part| part == IN_CARGOS_FOLDER)
}

const TOOLCHAIN_TOML: &str = include_str!("../../../rust-toolchain.toml");

fn parse_channel(toml: &str) -> Option<&str> {
    toml.lines().find_map(|line| {
        line.trim()
            .strip_prefix("channel")?
            .trim_start()
            .strip_prefix('=')?
            .trim()
            .strip_prefix('"')?
            .strip_suffix('"')
    })
}

fn pinned_channel() -> Option<&'static str> {
    parse_channel(TOOLCHAIN_TOML)
}

fn rustc_program() -> std::ffi::OsString {
    std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into())
}

fn rustc_command(
    rustc: &std::ffi::OsStr,
    work_dir: &Path,
    toolchain: Option<&std::ffi::OsStr>,
) -> Command {
    let mut cmd = pinned(Command::new(rustc), toolchain);
    cmd.current_dir(work_dir);
    cmd
}
/// With this toolchain, or with the one that `rust-toolchain.toml` pins.
fn pinned(mut cmd: Command, toolchain: Option<&std::ffi::OsStr>) -> Command {
    match toolchain.or_else(|| pinned_channel().map(std::ffi::OsStr::new)) {
        Some(channel) => {
            cmd.env("RUSTUP_TOOLCHAIN", channel);
        }
        None => {
            cmd.env_remove("RUSTUP_TOOLCHAIN");
        }
    }
    cmd
}

/// Returns the `rustc` binary path and `--version` line observed inside `work_dir` using the same
/// command as [`build`], noting when it differs from the pinned `rust-toolchain.toml` channel.
pub fn rustc_version(work_dir: &Path) -> String {
    let rustc = rustc_program();
    let toolchain = std::env::var_os("RUSTUP_TOOLCHAIN");
    rustc_version_in(&rustc, work_dir, toolchain.as_deref())
}

fn rustc_version_in(
    rustc: &std::ffi::OsStr,
    work_dir: &Path,
    toolchain: Option<&std::ffi::OsStr>,
) -> String {
    match rustc_command(rustc, work_dir, toolchain)
        .arg("--version")
        .output()
    {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            let line = text.trim();
            let actual = line.split_whitespace().nth(1);
            match (actual, pinned_channel()) {
                (Some(actual), Some(pinned)) if actual != pinned => format!(
                    "{} ({line}; NOT pinned {pinned} from rust-toolchain.toml)",
                    Path::new(rustc).display()
                ),
                _ => format!("{} ({line})", Path::new(rustc).display()),
            }
        }
        Ok(out) => format!(
            "{} (exit {}, stderr: {})",
            Path::new(rustc).display(),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ),
        Err(err) => format!("{} (failed to run: {err})", Path::new(rustc).display()),
    }
}

fn compile(
    spec: &Spec,
    arch: TargetArch,
    work_dir: &Path,
    file_name: &str,
    image_base: &str,
    flat: bool,
) -> Result<Vec<u8>, BuildError> {
    let rustc = rustc_program();
    let toolchain = std::env::var_os("RUSTUP_TOOLCHAIN");
    let out_file = work_dir.join(format!("{}.{}.{image_base}.out", spec.name, arch.name()));
    let mut cmd = rustc_command(&rustc, work_dir, toolchain.as_deref());
    cmd.args([
        "--edition=2024",
        "--target",
        arch.triple(),
        "-C",
        "opt-level=s",
        "-C",
        "panic=abort",
        "-C",
        "relocation-model=static",
        "-C",
        "link-arg=-e_start",
        "-C",
    ]);
    cmd.arg(format!("link-arg=--image-base={image_base}"));
    if flat {
        // Without fat LTO and disabled unwind tables, x86-64 emits a stray CIE-only .eh_frame
        // before .text in `--oformat=binary` output.
        cmd.args([
            "-C",
            "force-unwind-tables=no",
            "-C",
            "lto=fat",
            "-C",
            "link-arg=--oformat=binary",
        ]);
    } else {
        cmd.args(["-C", "link-arg=--strip-all"]);
    }
    let output = cmd.arg(file_name).arg("-o").arg(&out_file).output()?;
    if !output.status.success() {
        return Err(BuildError::Compile {
            program: spec.name,
            arch,
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    Ok(fs::read(&out_file)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facts::Due;
    use std::ffi::OsStr;

    #[test]
    fn a_program_that_names_its_builder_is_noticed() {
        let name = |path: &str| names_its_builder(format!("ELF {path} index").as_bytes());
        assert!(name("/a/cargo/registry/src/index/libc-0.2/src/lib.rs"));
        assert!(!name("/rustc/0123/library/core/src/fmt/mod.rs"));
        assert!(!names_its_builder(b"/registry"))
    }

    /// Those that no case has on a CPU where they should lack something, and those that are there twice.
    fn for_nothing(list: &[(&'static str, Lacks)]) -> Vec<&'static str> {
        let mut before = BTreeSet::new();
        let wrong = list.iter().filter(|(name, lacks)| {
            let on = |arch: &TargetArch| match lacks {
                Lacks::On(its) => its == arch,
                Lacks::Everywhere | Lacks::As(_) => true,
            };
            let archs = [TargetArch::X86_64, TargetArch::Aarch64];
            let mut cases = archs.into_iter().filter(on).flat_map(slice_2);
            !cases.any(|case| case.name == *name) || !before.insert(*name)
        });
        wrong.map(|(name, _)| *name).collect()
    }
    /// Four threads, or nobody is in the way.
    #[test]
    fn whoever_stands_in_the_way_is_told_all() {
        let told = |name| {
            let timed = TIMED.iter().find(|timed| timed.name == name);
            timed.expect(name).args()
        };
        let all = [
            "contended",
            "contended-long",
            "trees",
            "phases-20",
            "phases-100",
            "phases-500",
            "phases-change",
        ];
        let all = all.map(told);
        let want = [
            "6000000 4 short",
            "400000 4 long",
            "4 16 120",
            "60000 20",
            "15000 100",
            "3000 500",
            "5000 300 after-two-short",
        ];
        assert_eq!(all, want.map(|one| [one]), "what the threads are told");
    }
    /// Each row says what its program does with files, and both sides have the same tree.
    #[test]
    fn whoever_works_with_files_is_told_how() {
        let told = TIMED_FILES.iter().filter(|timed| timed.ours().is_some());
        let told: Vec<_> = told.flat_map(Timed::args).collect();
        assert_eq!(
            told,
            ["3000 small", "60 large"],
            "what it is told about files"
        );
        for timed in TIMED_FILES {
            assert_eq!(timed.tree, Some(THE_TREE), "{}", timed.name)
        }
    }
    /// Each kind writes the same in the end. So only its argument says what was timed.
    #[test]
    fn whoever_waits_for_events_is_told_which() {
        let told: Vec<_> = EVENTS.iter().flat_map(Timed::args).collect();
        let want = [
            "100000 signals",
            "150000 set",
            "80000 timer",
            "2500 cpu-time",
            "25000 beside-work",
            "25000 beside-looks",
            "8000 long-beside-looks",
        ];
        assert_eq!(told, want, "what they are told to wait for");
    }
    /// Whoever brings a piece switches its case on here. Then its row has to come too, or nobody would ever compare it with Docker.
    #[test]
    fn whoever_waits_for_events_and_runs_is_timed() {
        let runs = |timed: &&Timed| {
            let mut all = crate::facts::cases();
            let its = all.find(|facts| facts.case.name == timed.name);
            matches!(its.expect(timed.name).due, Due::Now | Due::AlreadyIn(_))
        };
        let runs: Vec<_> = EVENTS.iter().filter(runs).map(|one| one.name).collect();
        let timed = TIMED.iter().filter(|one| one.events.is_some());
        let timed: Vec<_> = timed.map(|one| one.name).collect();
        assert_eq!(
            timed, runs,
            "`TIMED` lacks an event that runs on carrick, or has one that doesn't"
        )
    }
    /// Whoever is told of processes where threads are meant writes the same in the end, on both sides.
    #[test]
    fn whoever_touches_is_told_all() {
        let told = MEASURED.iter().map(|timed| {
            let [word] = &timed.args()[..] else {
                panic!("{} hears one word", timed.name)
            };
            format!("{}: {word}", timed.name)
        });
        let want = [
            "touches-1: 300 256 1 threads in-order",
            "touches-2: 300 256 2 threads in-order",
            "touches-4: 300 256 4 threads in-order",
            "touches-8: 300 256 8 threads in-order",
            "touches-1-apart: 60 256 1 threads apart",
            "touches-2-apart: 60 256 2 threads apart",
            "touches-4-apart: 60 256 4 threads apart",
            "touches-8-apart: 60 256 8 threads apart",
            "touches-2-processes: 300 256 2 processes in-order",
            "touches-4-processes: 300 256 4 processes in-order",
            "touches-8-processes: 300 256 8 processes in-order",
            "touches-2-processes-apart: 60 256 2 processes apart",
            "touches-4-processes-apart: 60 256 4 processes apart",
            "touches-8-processes-apart: 60 256 8 processes apart",
            "pairs-1: 200000 1",
            "pairs-4: 200000 4",
        ];
        assert_eq!(told.collect::<Vec<_>>(), want, "what they are told");
    }
    /// The 8-CPU rows that close slice 5 (#5400 check 4) each hear their rounds and are judged at 4× Docker.
    #[test]
    fn whoever_runs_at_eight_is_told_all() {
        let told = TIMED_EIGHT.iter().map(|timed| {
            assert_eq!(timed.limit, Limit::FOUR, "{}", timed.name);
            let [word] = &timed.args()[..] else {
                panic!("{} hears one word", timed.name)
            };
            format!("{}: {word}", timed.name)
        });
        let want = [
            "bytes-8-alone: 3000000 8",
            "shells-8: 10",
            "reads-8: 10",
            "pipelines-8: 10",
        ];
        assert_eq!(told.collect::<Vec<_>>(), want, "what they are told");
    }
    /// Whoever is told of the wrong kind of child is as fast as that one, on both sides.
    #[test]
    fn whoever_has_a_busy_thread_is_told_all() {
        let told = TIMED.iter().filter_map(|timed| {
            timed.beside?;
            Some(format!("{}: {}", timed.name, timed.args().join(" / ")))
        });
        let want = [
            "forks-beside-maps: 30000 fork maps 1",
            "forks-beside-writes: 30000 fork writes 1",
            "vforks-beside-maps: 60000 vfork maps 1",
            "vforks-beside-writes: 100000 vfork writes 1",
            "writes-beside-forks: 2000000 fork writes 1 every 300",
        ];
        assert_eq!(told.collect::<Vec<_>>(), want, "what they are told");
    }
    /// These are the ones that #4800 needs. A program that is told less does less, and on both sides, so `against-docker` itself
    /// wouldn't notice. `each_timed_fork_has_its_memory` shows that it does what it is told.
    #[test]
    fn a_timed_fork_is_told_all() {
        let told = |timed: Timed| timed.args().join(" ");
        let with_memory = TIMED.iter().filter_map(|timed| {
            timed.memory?;
            let touch = timed.first_touch();
            let touch = touch.map(|touch| format!("{} times {}", touch.starts.0, told(touch)));
            Some([
                timed.name.to_owned(),
                told(*timed),
                touch.unwrap_or_default(),
            ])
        });
        let all: Vec<_> = with_memory.collect();
        let want = [
            ["forks-1-mib", "45000 1", ""],
            ["forks-64-mib", "20000 64", "480 times 0 64"],
            [
                "forks-64-mib-written",
                "20000 64 written",
                "480 times 0 64 written",
            ],
            [
                "forks-64-mib-written-beside",
                "3000 64 written-beside",
                "480 times 0 64 written-beside",
            ],
            ["forks-512-mib", "6000 512", "60 times 0 512"],
            ["forks-64-mib-read", "8000 64 read", "480 times 0 64 read"],
        ];
        assert_eq!(all, want, "what forks is told")
    }
    #[test]
    fn no_finding_hides_another() {
        let otherwise = || Did::Otherwise("it says something else".into());
        let all = [
            ("lost", Did::Unwritten),
            ("known", Did::Unwritten),
            ("finished", Did::TheSame),
            ("fine", Did::TheSame),
            ("wrong", otherwise()),
            ("wrong-and-listed", otherwise()),
        ];
        let listed = BTreeSet::from(["known", "finished", "wrong-and-listed"]);
        let findings = findings(&all, &listed);
        let names = findings.iter().filter_map(|it| it.split(':').next());
        let names: Vec<_> = names.collect();
        let wanted = ["lost", "finished", "wrong", "wrong-and-listed"];
        assert_eq!(names, wanted, "somebody isn't named: {findings:#?}");
    }
    /// A name without a case would stay for ever, because nothing runs that could take it off.
    #[test]
    fn whoever_is_unfinished_is_a_case() {
        let mut list = UNFINISHED.to_vec();
        if wrong!(ANameWithoutACase) {
            list.push(("ppid", Lacks::Everywhere))
        }
        assert_eq!(for_nothing(&list), [""; 0], "no case has these names");
        // Only arm64 has `ctrel0`.
        let (x86, arm) = (TargetArch::X86_64, TargetArch::Aarch64);
        let made_up = [("ctrel0", Lacks::On(arm)), ("forks", Lacks::On(x86))];
        assert_eq!(for_nothing(&made_up), [""; 0]);
        let made_up = [
            ("ctrel0", Lacks::On(x86)),
            ("forks", Lacks::Everywhere),
            ("forks", Lacks::As(Form::Child)),
        ];
        assert_eq!(for_nothing(&made_up), ["ctrel0", "forks"])
    }
    /// Whoever takes a form off that list would see nothing: each case that is still there agrees with its record.
    #[test]
    fn linux_is_asked_about_each_case() {
        for arch in [TargetArch::X86_64, TargetArch::Aarch64] {
            let asked = asked_of_linux(arch);
            let missing = |form| {
                let cases = slice_2(arch).map(move |case| case.as_a(form));
                let missing = cases.filter(|case| !asked.contains(case));
                missing.map(|case| case.name).collect::<Vec<_>>()
            };
            for form in [Form::First, Form::Execed] {
                assert_eq!(
                    missing(form),
                    [""; 0],
                    "nobody asks Linux about these, {form:?} on {}",
                    arch.name()
                )
            }
            // `limits` too, whose record depends on the CPU.
            let first = LINUX.iter().map(|spec| Case::plain(spec.name));
            let missing: Vec<_> = first.filter(|case| !asked.contains(case)).collect();
            assert_eq!(missing, [], "nobody asks Linux about these programs");
        }
    }
    #[test]
    fn a_case_may_lack_something_in_one_place() {
        let (x86, arm) = (TargetArch::X86_64, TargetArch::Aarch64);
        let everywhere = [x86, arm].map(|arch| Form::ALL.map(|form| (arch, form)));
        let everywhere = everywhere.concat();
        let lacking = |place| {
            let lacks = |(arch, form): &(TargetArch, Form)| {
                lacks(&[("clones", place)], "clones", *arch, *form)
            };
            everywhere.iter().copied().filter(lacks).collect::<Vec<_>>()
        };
        assert_eq!(lacking(Lacks::Everywhere), everywhere);
        let as_process_1 = [(x86, Form::First), (arm, Form::First)];
        assert_eq!(lacking(Lacks::As(Form::First)), as_process_1);
        let on_arm64 = Form::ALL.map(|form| (arm, form));
        assert_eq!(lacking(Lacks::On(arm)), on_arm64);
        let other = [("clones", Lacks::Everywhere)];
        assert!(!lacks(&other, "waits", x86, Form::First))
    }

    #[test]
    fn rustc_version_uses_pinned_channel_in_temp_dir() {
        let dir = crate::folder::Folder::new("rustc").expect("a folder");
        let reported = rustc_version_in(OsStr::new("rustc"), &dir, None);
        let pinned = pinned_channel().expect("rust-toolchain.toml must pin a channel");
        assert!(
            reported.contains(&format!("rustc {pinned} ")) && !reported.contains("NOT pinned"),
            "{reported}"
        );
    }
}
