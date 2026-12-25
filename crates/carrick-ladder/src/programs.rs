//! The committed ladder test programs and the `rustc` build that reproduces them.
//!
//! Each program is a single `#![no_std]` `#![no_main]` Rust file compiled by the pinned `rustc`
//! alone (no C, no assembler, no linker script). The ones with Rust's standard library are a Cargo package,
//! `programs/std`.

use crate::{early, forms, toy::MAX_CODE};
use carrick_linux_abi::Call;
use carrick_wire::wrong;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs, io,
    path::{Path, PathBuf},
    process::Command,
};

/// Linux's calls that do something. Whoever writes a call puts it here. `tests/linux.rs` and `tests/features.rs` ask a running
/// kernel for all the others, the second one without a real machine, and `docs/linux.md` has a line for each of these.
pub const WRITTEN: &[Call] = &[
    Call::Write,
    Call::Writev,
    Call::Read,
    Call::Readv,
    Call::Pipe,
    Call::Pipe2,
    Call::Close,
    Call::CloseRange,
    Call::Fstat,
    Call::Dup,
    Call::Dup2,
    Call::Dup3,
    Call::Fcntl,
    Call::Poll,
    Call::Ppoll,
    Call::Brk,
    Call::Mmap,
    Call::Munmap,
    Call::Mprotect,
    Call::Mremap,
    Call::Madvise,
    Call::Getrandom,
    Call::ArchPrctl,
    Call::Prctl,
    Call::Futex,
    Call::RtSigaction,
    Call::RtSigprocmask,
    Call::RtSigpending,
    Call::Kill,
    Call::Tkill,
    Call::Tgkill,
    Call::Sigaltstack,
    Call::SetRobustList,
    Call::GetRobustList,
    Call::Prlimit64,
    Call::Umask,
    Call::Open,
    Call::Openat,
    Call::Lseek,
    Call::Pread64,
    Call::Chdir,
    Call::Fchdir,
    Call::Getcwd,
    Call::Readlink,
    Call::Readlinkat,
    Call::Stat,
    Call::Lstat,
    Call::Newfstatat,
    Call::Statx,
    Call::Access,
    Call::Faccessat,
    Call::Faccessat2,
    Call::Getdents64,
    Call::Ioctl,
    Call::Fadvise64,
    Call::Uname,
    Call::Getuid,
    Call::Geteuid,
    Call::Getgid,
    Call::Getegid,
    Call::Setuid,
    Call::Setgid,
    Call::SchedGetaffinity,
    Call::Sysinfo,
    Call::ClockGettime,
    Call::ClockGetres,
    Call::Gettimeofday,
    Call::Time,
    Call::Execve,
    Call::Clone,
    Call::Fork,
    Call::Vfork,
    Call::Wait4,
    Call::Waitid,
    Call::Getpid,
    Call::Getppid,
    Call::Gettid,
    Call::Setpgid,
    Call::Getpgid,
    Call::Getpgrp,
    Call::Setsid,
    Call::Getsid,
    Call::SchedYield,
    Call::SetTidAddress,
    Call::Exit,
    Call::ExitGroup,
];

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
    /// The same, but for Linux and not a program by itself: it goes in front of one.
    Front,
}

/// The first part of its file's name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Archive(pub &'static str);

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

pub const LINUX: &[Spec] = &[
    Spec {
        name: "hello",
        kind: ProgramKind::Linux,
    },
    Spec {
        name: "edges",
        kind: ProgramKind::Linux,
    },
    Spec {
        name: "limits",
        kind: ProgramKind::Linux,
    },
    Spec {
        name: "fault",
        kind: ProgramKind::Linux,
    },
    Spec {
        name: "calls",
        kind: ProgramKind::Linux,
    },
    Spec {
        name: "lines",
        kind: ProgramKind::Linux,
    },
    Spec {
        name: "touches",
        kind: ProgramKind::Linux,
    },
];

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
];

/// For Linux too, but what it does is for its arguments to say. So there is no record of it.
pub const ASKS: Spec = Spec {
    name: "asks",
    kind: ProgramKind::Linux,
};

/// Takes all the memory of its machine. Real Linux has more of that than anybody wants to lose, so there is no record.
pub const TAKES: Spec = linux("takes");
/// On real Linux, it becomes another one, started as carrick would start it.
pub const START: Spec = linux("start");
/// Becomes another one too, but on a Linux that doesn't have one of its calls. Or it says which calls that one makes.
pub const REFUSES: Spec = linux("refuses");
/// Makes the one call that `refuses` needs too. A test looks whether it's still refused and heard, and carrick never runs it.
pub const SENDS: Spec = linux("sends");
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
pub const CHILDREN: &[Spec] = &[
    linux("first_child"),
    linux("first_program"),
    linux("second_program"),
    linux("becomes"),
    linux("execs"),
    linux("fresh"),
    linux("often"),
    linux("kills"),
    linux("signals"),
    linux("targets"),
    linux("carries"),
    linux("strikes"),
    linux("init"),
    linux("exitfork"),
    linux("subshell"),
    linux("inherits"),
    linux("orphans"),
    linux("rewrite"),
    linux("untouched"),
    linux("pipes"),
    linux("thousand"),
    linux("storm"),
    linux("forks"),
    linux("pingpong"),
    linux("maps"),
    linux("mappings"),
    linux("moves"),
    linux("remaps"),
    linux("orders"),
    linux("deepstack"),
    linux("waits"),
    linux("groups"),
    linux("packs"),
    linux("regroup"),
    linux("another"),
    linux("clones"),
    linux("null"),
    linux("descriptors"),
    linux("manyfiles"),
    linux("pages"),
    linux("sleepers"),
    linux("again"),
    linux("ends"),
    linux("costs"),
];

/// Written from the manual pages alone: one for each call or family of calls, and named after it. Each asks its call what the page
/// promises, and what real Linux says where the page leaves something open. Those for calls of a later slice are in [`early`] until
/// it begins.
///
/// What they say doesn't depend on who runs them as the first process of a container. Elsewhere `getppid` could say something else
/// in two lines: if its own parent ends meanwhile, or if it runs in a process that asks for orphans.
///
/// **To add one:**
/// 1. Write `programs/NAME.rs`, on top of `programs/shared.rs`. It has a line for each question, with what came back.
/// 2. Put it here, and each way to run it in `SLICE_2`, or both in [`early`].
/// 3. Build it for both CPUs, as [`build`] does. The test `the_programs_are_built_from_their_source` says if the committed files are
///    others.
/// 4. The test `native_linux_agrees_with_the_record` prints a missing record. On x86-64 it runs here, and for arm64 CI's log has it.
///    For a later slice that is `early::the_records_are_what_linux_says`.
/// 5. `programs_from_the_manuals` in `tests/children.rs` then runs it on carrick by itself.
pub const MANUALS: &[Spec] = &[
    linux("clocks"),
    linux("dumpable"),
    linux("forks_like_glibc"),
    linux("getppid"),
    linux("futex_wake"),
    linux("getrandom"),
    linux("kill"),
    linux("mprotect"),
    linux("no_new_privs"),
    linux("onememory"),
    linux("openat"),
    linux("prlimit64"),
    linux("reads_input"),
    linux("robust_list"),
    linux("rt_sigaction"),
    linux("rt_sigprocmask"),
    linux("sched_getaffinity"),
    linux("sigaltstack"),
    linux("sysinfo"),
    linux("users"),
    linux("vforks"),
    linux("wait4"),
];

pub(crate) const fn linux(name: &'static str) -> Spec {
    Spec {
        name,
        kind: ProgramKind::Linux,
    }
}

/// Slice 2's programs from the old carrick: the ones that `docs/design/linux-tests.md` gives it.
pub const STD: &[Spec] = &[
    with_std("bigallocfree"),
    with_std("bigread"),
    with_std("brkheapgrow"),
    with_std("budget_two_proc"),
    with_std("clonestack"),
    with_std("ctrel0"),
    with_std("dsrconstantpool"),
    with_std("dupclosestdin"),
    with_std("execpermitchurn"),
    with_std("exitstatus127"),
    with_std("fcntlstdio"),
    with_std("forkaltstack"),
    with_std("forkcow"),
    with_std("forkfpregs"),
    with_std("forkheapalloc"),
    with_std("forkhighva"),
    with_std("forksnapshot"),
    with_std("mailboxregs"),
    with_std("mmapanonreuse"),
    with_std("mmapcage"),
    with_std("mmaprecl"),
    with_std("mmapreuse"),
    with_std("mmapzerofill"),
    with_std("nativex18"),
    with_std("nofiledefault"),
    with_std("pagetablegrow"),
    with_std("pidnsroot"),
    with_std("pipeszcrossend"),
    with_std("rlimitroundtrip"),
    with_std("syscallregpreserve"),
    with_std("waitexitstorm"),
];
/// These ask about registers that no other CPU has.
const ARM64_ONLY: [&str; 4] = ["ctrel0", "mailboxregs", "nativex18", "syscallregpreserve"];

const fn with_std(name: &'static str) -> Spec {
    in_archive(name, Archive("std"))
}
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
        &START,
        &REFUSES,
        &SENDS,
        &SURROUNDINGS,
        &TIMES,
        &NOTHING,
        &INTERPRETS,
        &KEEPS_INPUT,
        &RUNS_IT,
        &IN_A_CHILD,
    ];
    let linux = LINUX.iter().chain(CHILDREN).chain(MANUALS).chain(STD);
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
    pub input: Input,
    pub form: Form,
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
}
impl Input {
    pub fn bytes(self) -> Option<Vec<u8>> {
        match self {
            Input::Nothing | Input::Letters => None,
            Input::Counted(count) => Some((0..=250).cycle().take(count as usize).collect()),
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
/// The committed program with this name.
pub fn named(name: &str) -> &'static Spec {
    let found = all().chain(early::all()).find(|spec| spec.name == name);
    found.unwrap_or_else(|| panic!("no program is called {name}"))
}

/// How often a timed program does what it does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rounds(pub u32);
/// A program that `against-docker` times, and how.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timed {
    /// Whoever wants only this one names it so. No two have the same.
    pub name: &'static str,
    pub program: &'static str,
    /// Its first argument. A program without one always does the same.
    pub rounds: Option<Rounds>,
    /// What it has in use before its first round: its other arguments, and only `forks` takes them.
    pub memory: Option<Memory>,
    /// How many MiB it writes to without being told, by its own source. 0 if they are few.
    pub takes: u32,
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
            program,
            rounds,
            memory: None,
            takes: 0,
        }
    }
    const fn forks_with(name: &'static str, mib: u32, then: Then, rounds: Rounds) -> Timed {
        Timed {
            name,
            memory: Some(Memory { mib, then }),
            ..Timed::plain("forks", Some(rounds))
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
    /// What stands behind its name, in Docker and on carrick.
    pub fn args(&self) -> Vec<String> {
        let rounds = self.rounds.map(|Rounds(rounds)| rounds.to_string());
        let memory = self.memory.filter(|_| !wrong!(NobodyAsksForTheMemory));
        let mib = memory.map(|memory| memory.mib.to_string());
        let then = memory.and_then(|memory| memory.then.word());
        let then = then.map(str::to_owned);
        rounds.into_iter().chain(mib).chain(then).collect()
    }
    /// The same without a round, if it has memory: it starts, writes to all of that for the first time, and ends.
    pub fn first_touch(&self) -> Option<Timed> {
        let none = Rounds(if wrong!(TheFirstTouchForksToo) { 1 } else { 0 });
        self.memory.map(|_| Timed {
            rounds: Some(none),
            ..*self
        })
    }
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
/// Two of slice 1, and the others of slice 2. In Docker each of them has to take a second at least, on every machine that we time.
///
/// #4800 is about a fork of a program that has much memory in use, so `forks` is here with that too. Its rounds are for a fast
/// machine whose Linux uses huge pages. Without them each fork takes 20 times as long there, and is no measure anyway:
/// `times::has_small_pages`.
///
/// The last one may take carrick minutes for each turn. So it comes when all others have their answer.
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
];
/// Those that a slice wants timed and that carrick can't run yet, with what each lacks. The slice can't close before they are
/// timed too. `tests/ladder.rs` notices once one lacks nothing any more: then it moves up to [`TIMED`]. Slice 2 has none left.
pub const NOT_TIMED_YET: &[(&str, &str)] = &[];

/// What carrick has to do on this CPU as real Linux does it, to close slice 2.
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
const SLICE_2: &[Case] = &[
    Case::plain("first_child"),
    Case {
        name: "first_child-child",
        args: &["child"],
        ..Case::plain("first_child")
    },
    Case {
        brings: &["second_program"],
        ..Case::plain("first_program")
    },
    Case {
        brings: &["second_program"],
        ..Case::plain("becomes")
    },
    Case {
        brings: &["no_program", "not_executable"],
        ..Case::plain("execs")
    },
    Case {
        brings: &["fresh"],
        ..Case::plain("fresh")
    },
    Case {
        args: &["2000"],
        brings: &["often"],
        ..Case::plain("often")
    },
    Case::plain("kills"),
    Case {
        name: "kills-sigpipe",
        args: &["sigpipe"],
        ..Case::plain("kills")
    },
    Case {
        name: "kills-abort",
        args: &["abort"],
        ..Case::plain("kills")
    },
    Case {
        name: "kills-fault",
        args: &["fault"],
        ..Case::plain("kills")
    },
    Case::plain("signals"),
    Case::plain("targets"),
    Case {
        brings: &["carries"],
        ..Case::plain("carries")
    },
    Case::plain("strikes"),
    Case::plain("init"),
    Case::plain("exitfork"),
    Case::plain("subshell"),
    Case::plain("inherits"),
    Case::plain("orphans"),
    Case {
        name: "orphans-crowd",
        args: &["crowd"],
        ..Case::plain("orphans")
    },
    Case {
        args: &["6"],
        ..Case::plain("rewrite")
    },
    Case::plain("untouched"),
    Case::plain("pipes"),
    Case::plain("thousand"),
    Case {
        brings: &["storm"],
        ..Case::plain("storm")
    },
    // Only children that end by themselves. Here these meet each other far more often than in the whole storm.
    Case {
        name: "storm-exit-orphan",
        args: &["exit", "orphan"],
        ..Case::plain("storm")
    },
    // `against-docker` times `forks`, `pingpong` and `rewrite`. There they do far more: `programs::TIMED`.
    Case {
        args: &["1000"],
        ..Case::plain("forks")
    },
    Case {
        name: "forks-written",
        args: &["100", "1", "written"],
        ..Case::plain("forks")
    },
    Case {
        name: "forks-written-beside",
        args: &["100", "1", "written-beside"],
        ..Case::plain("forks")
    },
    Case {
        name: "forks-read",
        args: &["20", "1", "read"],
        ..Case::plain("forks")
    },
    Case {
        args: &["5000"],
        ..Case::plain("pingpong")
    },
    // What the manuals leave open.
    Case::plain("maps"),
    Case::plain("mappings"),
    Case::plain("moves"),
    Case::plain("remaps"),
    Case {
        name: "remaps-limits",
        args: &["limits"],
        ..Case::plain("remaps")
    },
    Case::plain("orders"),
    Case {
        name: "mappings-child",
        args: &["child"],
        ..Case::plain("mappings")
    },
    Case::plain("deepstack"),
    Case::plain("waits"),
    Case::plain("groups"),
    Case::plain("packs"),
    Case::plain("regroup"),
    Case {
        name: "regroup-ignored",
        args: &["ignored"],
        ..Case::plain("regroup")
    },
    Case {
        brings: &["another"],
        ..Case::plain("another")
    },
    Case::plain("clones"),
    Case::plain("null"),
    Case::plain("descriptors"),
    Case::plain("manyfiles"),
    Case::plain("pages"),
    Case::plain("sleepers"),
    // It goes on when there is no memory, for `tests/stumble.rs`.
    Case::plain("again"),
    Case {
        name: "ends-exit",
        args: &["exit", "2000"],
        ..Case::plain("ends")
    },
    Case {
        name: "ends-orphan",
        args: &["orphan", "2000"],
        ..Case::plain("ends")
    },
    Case {
        name: "ends-exec",
        args: &["exec", "2000"],
        brings: &["ends"],
        ..Case::plain("ends")
    },
    Case {
        name: "ends-kill",
        args: &["kill", "2000"],
        ..Case::plain("ends")
    },
    // What a round of these costs, `tests/children.rs` counts.
    Case {
        name: "costs-fork",
        args: &["fork", "100", "3", "2", "4", "1"],
        ..Case::plain("costs")
    },
    Case {
        name: "costs-pipe",
        args: &["pipe", "100"],
        ..Case::plain("costs")
    },
    Case {
        name: "costs-yield",
        args: &["yield", "100"],
        ..Case::plain("costs")
    },
    // What the manuals promise: `MANUALS`.
    Case::plain("clocks"),
    Case {
        name: "clocks-older",
        args: &["older"],
        ..Case::plain("clocks")
    },
    Case {
        brings: &["dumpable"],
        ..Case::plain("dumpable")
    },
    Case::plain("forks_like_glibc"),
    Case::plain("getppid"),
    Case::plain("futex_wake"),
    Case::plain("getrandom"),
    Case::plain("kill"),
    Case::plain("mprotect"),
    Case {
        brings: &["no_new_privs"],
        ..Case::plain("no_new_privs")
    },
    Case::plain("onememory"),
    Case::plain("openat"),
    Case::plain("prlimit64"),
    Case {
        name: "prlimit64-each",
        args: &["each"],
        ..Case::plain("prlimit64")
    },
    Case {
        name: "prlimit64-memory",
        args: &["memory"],
        ..Case::plain("prlimit64")
    },
    Case {
        name: "prlimit64-others",
        args: &["others"],
        ..Case::plain("prlimit64")
    },
    Case {
        input: Input::Counted(200_000),
        ..Case::plain("reads_input")
    },
    Case::plain("robust_list"),
    Case {
        name: "robust_list-others",
        args: &["others"],
        ..Case::plain("robust_list")
    },
    Case::plain("rt_sigaction"),
    Case::plain("rt_sigprocmask"),
    Case::plain("sched_getaffinity"),
    Case::plain("sigaltstack"),
    Case::plain("sysinfo"),
    Case::plain("users"),
    Case::plain("vforks"),
    Case::plain("wait4"),
    Case {
        name: "wait4-after-exec",
        args: &["after-exec"],
        brings: &["wait4"],
        ..Case::plain("wait4")
    },
    Case {
        name: "wait4-clones",
        args: &["clones"],
        ..Case::plain("wait4")
    },
    Case {
        name: "wait4-clones-usr1",
        args: &["clones-usr1"],
        ..Case::plain("wait4")
    },
    Case {
        name: "wait4-groups",
        args: &["groups"],
        ..Case::plain("wait4")
    },
    Case {
        name: "wait4-ignored",
        args: &["ignored"],
        ..Case::plain("wait4")
    },
    Case {
        name: "wait4-last-signals",
        args: &["last-signals"],
        ..Case::plain("wait4")
    },
    Case {
        name: "wait4-options",
        args: &["options"],
        ..Case::plain("wait4")
    },
    // From here on the old carrick's.
    Case::plain("bigallocfree"),
    Case::plain("bigread"),
    Case::plain("brkheapgrow"),
    Case::plain("budget_two_proc"),
    Case::plain("clonestack"),
    Case::plain("ctrel0"),
    Case::plain("dsrconstantpool"),
    Case::plain("dupclosestdin"),
    Case::plain("execpermitchurn"),
    // Only so do its children call `execve`.
    Case {
        name: "execpermitchurn-execve",
        env: &["EXECPERMITCHURN_MODE=execve"],
        ..Case::plain("execpermitchurn")
    },
    Case::plain("exitstatus127"),
    Case::plain("fcntlstdio"),
    Case::plain("forkaltstack"),
    Case::plain("forkcow"),
    Case::plain("forkfpregs"),
    Case::plain("forkheapalloc"),
    Case::plain("forkhighva"),
    Case::plain("forksnapshot"),
    Case::plain("mailboxregs"),
    Case::plain("mmapanonreuse"),
    Case::plain("mmapcage"),
    Case::plain("mmaprecl"),
    Case::plain("mmapreuse"),
    Case::plain("mmapzerofill"),
    Case::plain("nativex18"),
    Case::plain("nofiledefault"),
    Case::plain("pagetablegrow"),
    Case::plain("pidnsroot"),
    Case::plain("pipeszcrossend"),
    Case::plain("rlimitroundtrip"),
    Case::plain("syscallregpreserve"),
    Case::plain("waitexitstorm"),
];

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
/// Cases of slice 2 that ask for something that nobody has written. `every_form_of_every_program` wants exactly these. So
/// whoever writes the last call that one of them lacks takes it off here, and then it can't fall back unnoticed. If it lacks
/// something in one form or on one CPU only, it says so here. Slice 2 closes when nothing is left.
pub fn unfinished(arch: TargetArch, form: Form) -> impl Iterator<Item = &'static str> {
    let stays = wrong!(AFinishedOneStaysListed).then_some("forks");
    let names = slice_2(arch).map(|case| case.name);
    names.filter(move |name| lacks(UNFINISHED, name, arch, form) || stays == Some(*name))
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
const DOES_WITHOUT: &[(&str, Lacks, u64)] = &[];
/// How many calls that nobody has written this case makes in its form, and still says what it says on Linux.
pub fn does_without(case: &Case, arch: TargetArch) -> u64 {
    let its =
        |(name, place, _): &&(&str, Lacks, u64)| *name == case.name && place.is_so(arch, case.form);
    DOES_WITHOUT
        .iter()
        .find(its)
        .map_or(0, |(.., calls)| *calls)
}
/// Those that need one CPU, because carrick has no `/proc` yet. On real Linux they ask there whether another process sleeps. With
/// one CPU it does as soon as they run, and with two it only nearly always does. So they do without what they would open there.
pub const ON_ONE: &[&str] = &["another", "regroup", "regroup-ignored"];
fn lacks(list: &[(&str, Lacks)], name: &str, arch: TargetArch, form: Form) -> bool {
    let its = |(one, place): &(&str, Lacks)| *one == name && place.is_so(arch, form);
    list.iter().any(its)
}
const UNFINISHED: &[(&str, Lacks)] = &[("waits", Lacks::Everywhere), ("clones", Lacks::Everywhere)];

/// Cases of slice 2 that say something else in a child of process 1, because they ask for what only process 1 has: signals from
/// inside its container don't end it, it inherits orphans, it has no parent, and it can't have a sibling. Each has a record of
/// its own for that. `another`, `groups`, `regroup`, `packs`, `strikes`, `targets` and `wait4 last-signals` do nothing there but say
/// that they have to be process 1.
pub fn otherwise_in_a_child(arch: TargetArch) -> impl Iterator<Item = &'static Case> {
    let cases = OTHERWISE_IN_A_CHILD.iter();
    cases.filter(move |case| case.spec().is_for(arch))
}
const OTHERWISE_IN_A_CHILD: &[Case] = &[
    Case {
        name: "kills-in-a-child",
        ..Case::plain("kills").in_a_child()
    },
    Case {
        name: "kills-sigpipe-in-a-child",
        args: &["sigpipe"],
        ..Case::plain("kills").in_a_child()
    },
    Case {
        name: "kills-abort-in-a-child",
        args: &["abort"],
        ..Case::plain("kills").in_a_child()
    },
    Case {
        name: "signals-in-a-child",
        ..Case::plain("signals").in_a_child()
    },
    Case {
        name: "targets-in-a-child",
        ..Case::plain("targets").in_a_child()
    },
    Case {
        name: "strikes-in-a-child",
        ..Case::plain("strikes").in_a_child()
    },
    Case {
        name: "packs-in-a-child",
        ..Case::plain("packs").in_a_child()
    },
    Case {
        name: "another-in-a-child",
        ..Case::plain("another").in_a_child()
    },
    Case {
        name: "groups-in-a-child",
        ..Case::plain("groups").in_a_child()
    },
    Case {
        name: "regroup-in-a-child",
        ..Case::plain("regroup").in_a_child()
    },
    Case {
        name: "regroup-ignored-in-a-child",
        args: &["ignored"],
        ..Case::plain("regroup").in_a_child()
    },
    Case {
        name: "orphans-in-a-child",
        ..Case::plain("orphans").in_a_child()
    },
    Case {
        name: "subshell-in-a-child",
        ..Case::plain("subshell").in_a_child()
    },
    Case {
        name: "inherits-in-a-child",
        ..Case::plain("inherits").in_a_child()
    },
    Case {
        name: "storm-in-a-child",
        ..Case::plain("storm").in_a_child()
    },
    Case {
        name: "storm-exit-orphan-in-a-child",
        args: &["exit", "orphan"],
        ..Case::plain("storm").in_a_child()
    },
    Case {
        name: "ends-orphan-in-a-child",
        args: &["orphan", "2000"],
        ..Case::plain("ends").in_a_child()
    },
    Case {
        name: "clones-in-a-child",
        ..Case::plain("clones").in_a_child()
    },
    Case {
        name: "wait4-last-signals-in-a-child",
        args: &["last-signals"],
        ..Case::plain("wait4").in_a_child()
    },
    Case {
        name: "mailboxregs-in-a-child",
        ..Case::plain("mailboxregs").in_a_child()
    },
    Case {
        name: "pidnsroot-in-a-child",
        ..Case::plain("pidnsroot").in_a_child()
    },
];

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
}

impl From<io::Error> for BuildError {
    fn from(err: io::Error) -> Self {
        BuildError::Io(err)
    }
}

pub fn programs_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("programs")
}

/// What the programs from the manual pages have in common.
const SHARED: &str = "shared.rs";
/// What those about signals, threads and limits have in common beside it.
const SHARED_SIGNALS: &str = "shared_signals.rs";
/// What those about files, and those about how a program begins, have in common beside `SHARED`.
const SHARED_FILES: &str = "shared_files.rs";
pub fn source_path(spec: &Spec) -> PathBuf {
    match spec.kind {
        ProgramKind::Linux | ProgramKind::Toy | ProgramKind::Front => {
            programs_dir().join(format!("{}.rs", spec.name))
        }
        ProgramKind::Std(_) => std_dir().join(format!("src/bin/{}.rs", spec.name)),
    }
}
/// The package of the programs with the standard library.
fn std_dir() -> PathBuf {
    programs_dir().join("std")
}

/// The committed file that has it.
pub fn committed_path(spec: &Spec, arch: TargetArch) -> PathBuf {
    let file = match spec.kind {
        ProgramKind::Linux => format!("{}.{}", spec.name, arch.name()),
        ProgramKind::Std(Archive(archive)) => format!("{archive}.{}.tar.xz", arch.name()),
        ProgramKind::Toy | ProgramKind::Front => format!("{}.{}.bin", spec.name, arch.name()),
    };
    programs_dir().join(file)
}

pub fn committed_bytes(spec: &Spec, arch: TargetArch) -> io::Result<Vec<u8>> {
    let path = committed_path(spec, arch);
    match spec.kind {
        ProgramKind::Linux | ProgramKind::Toy | ProgramKind::Front => fs::read(path),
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
/// leak into panic location strings. A Linux program gets a folder of its own there, with these three files beside it. Toy programs are linked flat with `--oformat=binary` at two
/// image bases to verify they are position-independent and fit in [`MAX_CODE`] bytes.
///
/// The first program of an archive builds all of them, and the others find theirs.
pub fn build(spec: &Spec, arch: TargetArch, work_dir: &Path) -> Result<Vec<u8>, BuildError> {
    match spec.kind {
        ProgramKind::Linux => {
            let folder = work_dir.join(format!("{}.{}", spec.name, arch.name()));
            fs::create_dir_all(&folder)?;
            let source = format!("{}.rs", spec.name);
            for file in [SHARED, SHARED_SIGNALS, SHARED_FILES, &source] {
                fs::copy(programs_dir().join(file), folder.join(file))?;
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
            Ok(fs::read(
                target.join(arch.musl()).join("release").join(spec.name),
            )?)
        }
        ProgramKind::Toy | ProgramKind::Front => {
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
    use std::ffi::OsStr;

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
    /// These are the ones that #4800 needs. A program that is told less does less, and on both sides, so `against-docker` itself
    /// wouldn't notice. `each_timed_fork_has_its_memory` shows that it does what it is told.
    #[test]
    fn a_timed_fork_is_told_all() {
        let told = |timed: Timed| timed.args().join(" ");
        let with_memory = TIMED.iter().filter_map(|timed| {
            let touch = timed.first_touch()?;
            Some([timed.name.to_owned(), told(*timed), told(touch)])
        });
        let all: Vec<_> = with_memory.collect();
        let want = [
            ["forks-1-mib", "45000 1", "0 1"],
            ["forks-64-mib", "20000 64", "0 64"],
            ["forks-64-mib-written", "20000 64 written", "0 64 written"],
            [
                "forks-64-mib-written-beside",
                "3000 64 written-beside",
                "0 64 written-beside",
            ],
            ["forks-512-mib", "6000 512", "0 512"],
            ["forks-64-mib-read", "8000 64 read", "0 64 read"],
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
