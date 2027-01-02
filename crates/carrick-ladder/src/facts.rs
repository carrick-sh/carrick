//! What the tests know about each program, and about each call that does something.
//!
//! **There is one file for each program in `programs/facts`, and one for each call in `calls`.** The build script finds them, so
//! no list names them. Whoever needs a list makes it from here, as `programs::MANUALS` or `AFTER` in `tests/stumble.rs`. So
//! two branches that each add a program touch no file together.
//!
//! **To add a program from the manual pages:**
//! 1. Write `programs/NAME.rs`, on top of `programs/shared.rs`. It has a line for each question, with what came back.
//! 2. Write `programs/facts/NAME.rs`, with a [`Facts`] for each way to run it. One without anything special is
//!    `Facts::of(Case::plain("NAME"))`. If its slice hasn't begun, it says so in [`Facts::due`], and `early::SLICES` has that slice.
//! 3. Build it for both CPUs, as [`build`] does. The test `the_programs_are_built_from_their_source`
//!    says if the committed files are others.
//! 4. The test `native_linux_agrees_with_the_record` prints a missing record. On x86-64 it runs here, and for arm64 CI's log has
//!    it. For a later slice that is `early::the_records_are_what_linux_says`.
//! 5. `programs_from_the_manuals` in `tests/children.rs` then runs it on carrick by itself.
//! 6. For a later slice, `CARRICK_CASE=CASE cargo test -p carrick-ladder --test native a_case_ends_as_its_facts_say` takes its memory and
//!    its children away on real Linux. It says which ends its [`Facts::after`] and [`Facts::may_never_end`] don't have: `src/loses.rs`.
//!
//! **A program that finds files** says in [`Case::files`] which ones. Those of Debian and Alpine themselves have no source here, so
//! they have no file either. They are in [`images::theirs`].
//!
//! **To make a call work,** write `calls/NAME.rs`. Until then `tests/linux.rs` and `tests/features.rs` want ENOSYS from it.
//!
//! **Each fact has its reason beside it.** The build stops at a file without one, or whose name is another program's.
//! `cargo fmt` doesn't see these files, because only the build script knows them. `every_file_is_found_and_formatted` in
//! `tests/facts.rs` does.

pub use crate::{
    early::{Image, LOCKS_WITH_AN_OWNER, Until},
    programs::*,
    refused::*,
};
pub use carrick_linux_abi::Call;
pub use carrick_wire::{End, How};

pub mod gather;

use crate::images;
use carrick::MostThreads;
use carrick_linux_abi::Programs;
use carrick_wire::wrong;
use core::num::NonZeroU32;

/// One program, and each way in which we run it.
#[derive(Clone, Copy, Debug)]
pub struct Program {
    pub spec: Spec,
    pub origin: Origin,
    /// Why only arm64 has it, if that is so.
    pub only_on_arm64: Option<&'static str>,
    /// None if it's only there because a case of another one [brings](Case::brings) it.
    pub cases: &'static [Facts],
}
/// Where a program comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// Slice 1's own.
    SliceOne,
    /// Ours, about what several calls do together.
    Ours,
    /// Ours too, written from the manual pages alone.
    Manual,
    /// The old carrick's.
    Old,
}
impl Program {
    const fn from(origin: Origin, spec: Spec, cases: &'static [Facts]) -> Program {
        Program {
            spec,
            origin,
            only_on_arm64: None,
            cases,
        }
    }
    pub const fn of_slice_1(name: &'static str, cases: &'static [Facts]) -> Program {
        Program::from(Origin::SliceOne, linux(name), cases)
    }
    pub const fn ours(name: &'static str, cases: &'static [Facts]) -> Program {
        Program::from(Origin::Ours, linux(name), cases)
    }
    pub const fn manual(name: &'static str, cases: &'static [Facts]) -> Program {
        Program::from(Origin::Manual, linux(name), cases)
    }
    /// Its file is in this archive.
    pub const fn old(
        archive: &'static str,
        name: &'static str,
        cases: &'static [Facts],
    ) -> Program {
        Program::from(Origin::Old, in_archive(name, Archive(archive)), cases)
    }
    /// Ours, but it needs a C library. So its source is in `programs/std` and its file in this archive, beside those of the old carrick's.
    pub const fn ours_with_a_library(
        archive: &'static str,
        name: &'static str,
        cases: &'static [Facts],
    ) -> Program {
        Program::from(Origin::Ours, in_archive(name, Archive(archive)), cases)
    }
    /// Whether one of its cases must pass, or whoever brings it.
    pub fn is_due(&self) -> bool {
        self.cases.is_empty() || self.cases.iter().any(Facts::is_due)
    }
}

/// A slice of the plan, by its number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Slice(pub u8);

/// One way to run a program, and what we expect of it. Most have nothing special: [`Facts::of`].
#[derive(Clone, Copy, Debug)]
pub struct Facts {
    pub case: Case,
    pub due: Due,
    /// It asks for something that nobody has written yet.
    pub lacks: Option<Missing>,
    /// It makes calls that nobody has written, and says the same without them.
    pub does_without: Option<Without>,
    pub cpus: Cpus,
    /// Why it says something else in a child of process 1, which then has a record of its own.
    pub otherwise_in_a_child: Option<&'static str>,
    /// Why real Linux runs it in Docker everywhere: [`needs_a_container`](crate::directly::needs_a_container). Most cases need none. Those
    /// that are [otherwise in a child](Facts::otherwise_in_a_child) are asked there as process 1 without a word here.
    pub container: Option<Container>,
    /// What it asks about itself at its start: its arguments, open files, signals, limits, or what else a process begins with. An `execve`
    /// changes some of that. So real Linux is asked about it as a child without one too, and that needs a container.
    pub asks_at_its_start: Option<&'static str>,
    /// Why real Linux says something else to it on arm64 than on x86-64.
    pub otherwise_on_arm64: Option<&'static str>,
    /// Older Linux releases whose answer differs from the main record. Each listed release may
    /// have its own record from that real Linux, used only when testing on that release.
    pub otherwise_on_linux: &'static [OlderLinux],
    /// Why it takes too long on our own arm64 CPU. `tests/forms.rs` leaves it out there, and there only.
    pub too_slow_on_soft_arm64: Option<&'static str>,
    pub stumbles: Stumbles,
    /// How it may end once it has lost a child or a call has said ENOMEM, if not as most others do.
    pub after: Option<After>,
    /// Why it may wait for ever if it loses a child, or a call of a child has no memory. On Linux it would too.
    pub may_never_end: Option<&'static str>,
    /// Nobody listens to its calls yet.
    pub unheard: Option<NotYetHeard>,
    /// Why it says the same if Linux refuses it any call but `exit` and `exit_group`.
    pub needs_nothing: Option<&'static str>,
    /// The same if that is so only on arm64.
    pub needs_nothing_on_arm64: Option<&'static str>,
    /// Why it makes so many calls that `refuses` can't hear them all.
    pub makes_millions: Option<&'static str>,
    /// The calls that it may miss without saying so.
    pub may_miss: &'static [Miss],
}
impl Facts {
    /// It has to pass, and there is nothing special about it.
    pub const fn of(case: Case) -> Facts {
        Facts {
            case,
            due: Due::Now,
            lacks: None,
            does_without: None,
            cpus: Cpus::Any,
            otherwise_in_a_child: None,
            container: None,
            asks_at_its_start: None,
            otherwise_on_arm64: None,
            otherwise_on_linux: &[],
            too_slow_on_soft_arm64: None,
            stumbles: Stumbles::AsTimeAllows,
            after: None,
            may_never_end: None,
            unheard: None,
            needs_nothing: None,
            needs_nothing_on_arm64: None,
            makes_millions: None,
            may_miss: &[],
        }
    }
    pub fn is_due(&self) -> bool {
        self.due == Due::Now
    }
    /// How it may end once it has lost a child or a call has said ENOMEM.
    pub fn ends_after(&self) -> &'static [End] {
        let others = match self.case.spec().kind {
            ProgramKind::Std(_) => WITH_A_LIBRARY,
            ProgramKind::Linux
            | ProgramKind::Toy
            | ProgramKind::ToyWithAClock
            | ProgramKind::Front => OTHERS,
        };
        self.after.map_or(others, |after| after.ends)
    }
}
/// When a case has to do on carrick what it does on real Linux. Before that we have only its record: [`crate::early`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Due {
    Now,
    With(Slice),
    /// It is this slice's, and does so already, though the slice isn't done. `tests/slice3.rs` holds it to that.
    AlreadyIn(Slice),
    /// It is this slice's, and asks for something that the slice doesn't bring.
    Later {
        slice: Slice,
        until: Until,
        why: &'static str,
    },
}
impl Due {
    /// The slice that it belongs to, if that hasn't ended.
    pub fn slice(self) -> Option<Slice> {
        match self {
            Due::Now => None,
            Due::With(slice) | Due::AlreadyIn(slice) | Due::Later { slice, .. } => Some(slice),
        }
    }
}
/// Why a case can't be a program of the machine itself, on real Linux.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Container {
    /// **It could do something to the machine that it runs on, and it would be root there.** So nobody ever tries it without a container: a
    /// signal to everybody or to number 1, which is the machine's own init, a program that only the end of process 1 ends, or new
    /// namespaces.
    Never(&'static str),
    /// It says something else without one. A test tries that, and refuses the word if it isn't so:
    /// `Linux::is_where_it_belongs`.
    Otherwise(&'static str),
    /// **It writes into its root folder.** Every other case has a root on which nobody may write. This one has Docker's own kind: what it
    /// writes lies over the image, and goes with its container. Each run has a container of its own, so it never finds what another one has
    /// left. Nobody ever tries it without one: there its root would be a folder of the machine.
    WithARootToWrite(&'static str),
    /// **It finds these trees in memory,** and otherwise what every case finds. Docker mounts them before it begins, and only for this case. They
    /// are empty, and they go with its container. Nobody ever tries it without one: there they would be mounted in the machine.
    WithMounts(&'static [Mounted], &'static str),
    /// **Its container may have only so many threads and processes together.** Docker sets the limit before it begins, and only for this case. Nobody
    /// ever tries it without one: there nothing would stop it. So the program has to count for itself too.
    WithAtMost(Tasks, &'static str),
    /// It isn't ours, and brings its own image. No facts say this: the image does. For now all of these stay in Docker (#5143).
    Official,
}
impl Container {
    pub const fn why(self) -> &'static str {
        match self {
            Container::Never(why)
            | Container::Otherwise(why)
            | Container::WithARootToWrite(why)
            | Container::WithMounts(_, why)
            | Container::WithAtMost(_, why) => why,
            Container::Official => "it is somebody else's program, in an image of theirs",
        }
    }
}
/// How many threads and processes a container may have together, its first process too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tasks(
    /// Bare: a count of threads.
    u32,
);
impl Tasks {
    /// In a fact this is looked at as it's compiled. Docker reads a 0 as "no limit", and GitHub's machines are small.
    ///
    /// ```
    /// use carrick_ladder::facts::Tasks;
    /// const GOOD: Tasks = Tasks::new(20);
    /// # assert_eq!(GOOD, GOOD);
    /// ```
    /// ```compile_fail,E0080
    /// use carrick_ladder::facts::Tasks;
    /// const NO_LIMIT: Tasks = Tasks::new(0);
    /// # assert_eq!(NO_LIMIT, NO_LIMIT);
    /// ```
    /// ```compile_fail,E0080
    /// use carrick_ladder::facts::Tasks;
    /// const TOO_MANY: Tasks = Tasks::new(101);
    /// # assert_eq!(TOO_MANY, TOO_MANY);
    /// ```
    ///
    /// Bare: a count of threads.
    pub const fn new(most: u32) -> Tasks {
        assert!(
            most > 0 && most <= 100,
            "a container may have at least one thread and at most 100"
        );
        Tasks(most)
    }
    /// What carrick gets for it.
    pub fn most(self) -> Option<MostThreads> {
        NonZeroU32::new(self.0).map(MostThreads::of)
    }
    /// What `docker create` gets for it.
    pub fn option(self) -> String {
        format!("--pids-limit={}", self.0)
    }
}
/// A size in MiB.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mib(
    /// Bare: a count of MiB.
    pub u32,
);
impl Mib {
    /// Bare: a count of bytes.
    pub fn bytes(self) -> u64 {
        u64::from(self.0) << 20
    }
}
/// A tree in memory for a case: where it is, and how many bytes fit in. Nothing of the machine's is in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mounted {
    at: &'static str,
    limit: Mib,
    may_run: bool,
}
impl Mounted {
    /// In a fact this is looked at as it's compiled: the path has to be a plain one that begins in the root, and there is no tree without a
    /// limit. Docker reads a 0 as "no limit".
    ///
    /// ```
    /// use carrick_ladder::facts::{Mib, Mounted};
    /// const GOOD: Mounted = Mounted::new("/a/b", Mib(1));
    /// # assert_eq!(GOOD, GOOD);
    /// ```
    /// ```compile_fail,E0080
    /// use carrick_ladder::facts::{Mib, Mounted};
    /// const NO_LIMIT: Mounted = Mounted::new("/a/b", Mib(0));
    /// # assert_eq!(NO_LIMIT, NO_LIMIT);
    /// ```
    /// ```compile_fail,E0080
    /// use carrick_ladder::facts::{Mib, Mounted};
    /// const ANOTHER_OPTION: Mounted = Mounted::new("/a:exec", Mib(1));
    /// # assert_eq!(ANOTHER_OPTION, ANOTHER_OPTION);
    /// ```
    pub const fn new(at: &'static str, limit: Mib) -> Mounted {
        assert!(
            is_a_plain_path(at.as_bytes()),
            "a tree is mounted at a path such as /a/b"
        );
        assert!(limit.0 > 0, "a tree without a limit could fill the machine");
        Mounted {
            at,
            limit,
            may_run: false,
        }
    }
    /// The same without a limit, for a test of ours. No fact has one: Docker is never asked about it.
    pub(crate) const fn without_a_limit(self) -> Mounted {
        Mounted {
            limit: Mib(0),
            ..self
        }
    }
    /// Programs may run from it. Without this none does, as in Docker.
    pub const fn may_run(self) -> Mounted {
        Mounted {
            may_run: true,
            ..self
        }
    }
    pub fn at(&self) -> &'static str {
        self.at
    }
    pub fn limit(&self) -> Mib {
        self.limit
    }
    pub fn programs(&self) -> Programs {
        if self.may_run {
            Programs::MayRun
        } else {
            Programs::NeverRun
        }
    }
    /// What `docker create` gets for it.
    pub fn option(&self) -> String {
        let Mounted { at, limit, may_run } = self;
        let runs = if *may_run { ",exec" } else { "" };
        let limit = if wrong!(AMountHasNoLimit) {
            String::new()
        } else {
            format!("size={}m,", limit.0)
        };
        format!("--tmpfs={at}:{limit}mode=1777{runs}")
    }
}
/// GitHub's machines are small, and a program may fill all of its trees.
const MOST_TOGETHER: Mib = Mib(255);
/// One tree at least, and all of them together no larger than that.
const fn fit_together(all: &[Mounted]) -> bool {
    let (mut at, mut sum) = (0, 0u32);
    while at < all.len() {
        sum = sum.saturating_add(all[at].limit.0);
        at += 1
    }
    sum > 0 && sum <= MOST_TOGETHER.0
}
/// Only letters, digits and lines between its slashes, and at least one name. So Docker can't read anything else in it.
///
/// Bare: a path that one of our facts has.
const fn is_a_plain_path(path: &[u8]) -> bool {
    if path.is_empty() || path[0] != b'/' || path[path.len() - 1] == b'/' {
        return false;
    }
    let mut at = 1;
    while at < path.len() {
        let is_fine = match path[at] {
            b'/' => path[at - 1] != b'/',
            other => other.is_ascii_alphanumeric() || other == b'_' || other == b'-',
        };
        if !is_fine {
            return false;
        }
        at += 1
    }
    true
}
#[derive(Clone, Copy, Debug)]
pub struct Missing {
    pub place: Lacks,
    pub why: &'static str,
}
#[derive(Clone, Copy, Debug)]
pub struct Without {
    pub place: Lacks,
    /// How many of them it makes.
    pub calls: u64,
    pub why: &'static str,
}
/// How many CPUs its machine may have.
#[derive(Clone, Copy, Debug)]
pub enum Cpus {
    Any,
    /// No more than one.
    One(&'static str),
    /// At least two.
    Two(&'static str),
}
impl Cpus {
    /// With so many it runs, once each.
    pub fn counts(self) -> &'static [u32] {
        match self {
            Cpus::Any => &[1, 2],
            Cpus::One(_) => &[1],
            Cpus::Two(_) => &[2],
        }
    }
}
/// Where it stumbles when memory runs out or a wait takes a while: `tests/stumble.rs`.
#[derive(Clone, Copy, Debug)]
pub enum Stumbles {
    AsTimeAllows,
    /// At each of its places, however long the others take.
    Everywhere(&'static str),
    /// As time allows, beside the others. And on one CPU at each of its places, in a test that has time for nothing else:
    /// `each_place_of_threads_may_lack_memory` and `each_wait_of_threads_may_take_a_while`. No time slice ends there. So whoever waits for
    /// another thread in such a program makes a call now and then, and nobody computes for ever.
    EachPlaceToo(&'static str),
    /// Only if there is more time than in a pull request, because one run of it takes seconds.
    AtNight(&'static str),
    /// As time allows in a pull request. Alone, all of its places take longer than a test may, so the night tries them in parts, on a
    /// machine each: `CARRICK_ALONE=1/4`. Each run lists the places that it has seen and tries its part of them once. Threads come in another
    /// order each time, so some places are missed, and some are on nobody's list.
    ///
    /// **Whoever changes such a case runs all of its parts by hand once, and puts the output into the pull request.**
    InParts(&'static str),
    /// As time allows in a pull request. Alone, only at the first place of each kind, however few places there were this time. For a program that has
    /// thousands more in one run than in the next: with a few less than a list holds, all of them would be a must, and that takes longer than
    /// a test may.
    EachKind(&'static str),
    Nowhere(&'static str),
}
/// Threads have brought new places where memory may run out or a wait take a while, and these programs come to them.
pub const OF_THREADS: Stumbles = Stumbles::EachPlaceToo("it came with the places of threads");
#[derive(Clone, Copy, Debug)]
pub struct After {
    pub ends: &'static [End],
    pub why: &'static str,
}
impl After {
    pub const fn ends(ends: &'static [End], why: &'static str) -> Option<After> {
        Some(After { ends, why })
    }
}
#[derive(Clone, Copy, Debug)]
pub struct NotYetHeard {
    /// Somebody has to listen before this slice begins.
    pub until: Slice,
    pub why: &'static str,
}
/// <https://github.com/carrick-sh/carrick/issues/4895>
pub const SIGNALS: &str = "it gets signals on purpose, and whoever listens to its calls makes some of them say EINTR (#4895)";

pub const fn exits(code: u32) -> End {
    End {
        how: How::Exited,
        code,
    }
}
pub const fn faults(signal: u32) -> End {
    End {
        how: How::Faulted,
        code: signal,
    }
}
/// abort(3). `tests/stumble.rs` runs each program as process 1, and SIGABRT from inside its container doesn't end that one. So it goes
/// on to what comes next in musl's `abort`, and no program may do that. Real Linux ends it with SIGSEGV too, and with SIGABRT only
/// if it isn't process 1.
pub const ABORTS: End = faults(11);

/// So a program ends that has lost a child, or had no memory for a call.
pub const OTHERS: &[End] = &[exits(1)];
/// Those that come with a C library and Rust's. Either one gives up if it gets no memory at its start, and so do these programs if
/// there is no child. Otherwise they say what a call has answered, and go on.
pub const WITH_A_LIBRARY: &[End] = &[exits(0), ABORTS];

/// A call that does something.
#[derive(Clone, Copy, Debug)]
pub struct Works {
    pub call: Call,
    /// What it may do if there is no memory for one thing that it wants. If a page of its program is missing, the program ends,
    /// whichever call that is.
    pub without_memory: &'static [Came],
    pub why: &'static str,
}
impl Works {
    pub const fn wants_none(call: Call) -> Works {
        Works {
            call,
            without_memory: &[],
            why: "it wants none",
        }
    }
}
/// What has come of one stumble.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Came {
    /// The launch has failed, and said so.
    NotStarted,
    /// A program needed the page, so it was ended.
    Ended,
    /// A program needed the page, and somebody else had just ended it. So that's an end which it has on Linux too.
    EndedBefore,
    /// There was no memory for a handler's frame, so SIGSEGV has ended the program. A frame that doesn't fit onto the stack ends one so on
    /// Linux.
    NoFrame,
    /// A call has said ENOMEM.
    Refused,
    /// The call answers what it always does. It had asked for memory in case it needs some, or somebody gave some back for it.
    Nothing,
    /// The call did a part of it and said how much that is.
    Part,
    /// A thread has queued, and gone on.
    Queued,
    /// The thread had to wait there anyway, for something that wasn't there yet.
    Anyway,
    /// The run never got to that place.
    Missed,
    /// It was more than one stumble.
    Often,
}

/// All that the build script has found. It checks the names with [`check`].
mod found {
    pub(super) mod programs {
        include!(concat!(env!("OUT_DIR"), "/programs.rs"));
    }
    pub(super) mod calls {
        include!(concat!(env!("OUT_DIR"), "/calls.rs"));
    }
}
/// Every program that has a file, by name.
pub fn programs() -> impl Iterator<Item = &'static Program> {
    let left_out = |program: &&Program| wrong!(AFileIsLeftOut) && program.spec.name == "hello";
    found::programs::ALL
        .iter()
        .filter(move |program| !left_out(program))
}
/// Every call that has a file, by name.
pub fn calls() -> impl Iterator<Item = &'static Works> {
    found::calls::ALL.iter()
}
/// The programs from there that have to run now.
pub fn due(origin: Origin) -> Vec<Spec> {
    let its = programs().filter(|program| program.origin == origin && program.is_due());
    its.map(|program| program.spec).collect()
}
/// Every case: those of our programs, by its program's name, and then those of the official images' own.
pub fn cases() -> impl Iterator<Item = &'static Facts> {
    let ours = programs().flat_map(|program| program.cases);
    ours.chain(images::theirs::ALL)
}
/// An older Linux `MAJOR.MINOR` release, strictly earlier than Linux 7.0 (the newest release
/// whose records carrick must match).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OlderLinuxVersion {
    major: u16,
    minor: u16,
}
impl OlderLinuxVersion {
    /// Creates an older Linux version, refusing 7.0 and later at compile time or runtime.
    pub const fn new(major: u16, minor: u16) -> OlderLinuxVersion {
        carrick_wire::check(major < 7, "an older Linux version must be before 7.0");
        OlderLinuxVersion { major, minor }
    }
    /// Creates an older Linux version, returning `None` for 7.0 and later.
    pub fn try_new(major: u16, minor: u16) -> Option<OlderLinuxVersion> {
        let allowed = major < 7 || wrong!(OlderLinuxAllowsSeven);
        allowed.then_some(OlderLinuxVersion { major, minor })
    }
    /// Parses a strict `MAJOR.MINOR` release strictly earlier than 7.0.
    pub fn parse(text: &str) -> Option<OlderLinuxVersion> {
        let (maj, min) = text.split_once('.')?;
        let major = maj.parse::<u16>().ok()?;
        let minor = min.parse::<u16>().ok()?;
        OlderLinuxVersion::try_new(major, minor)
    }
    pub const fn major(self) -> u16 {
        self.major
    }
    pub const fn minor(self) -> u16 {
        self.minor
    }
    /// True if `kernel` (from `/proc/sys/kernel/osrelease`) is this `MAJOR.MINOR` release.
    pub fn matches(self, kernel: &str) -> bool {
        let Some((maj, rest)) = kernel.split_once('.') else {
            return false;
        };
        let min = rest.split(['.', '-', '+', ' ']).next().unwrap_or(rest);
        let Ok(maj) = maj.parse::<u16>() else {
            return false;
        };
        let Ok(min) = min.parse::<u16>() else {
            return false;
        };
        maj == self.major && min == self.minor
    }
}
impl core::fmt::Display for OlderLinuxVersion {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}
/// An older Linux release whose answer for a case differs from the main record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OlderLinux {
    /// The kernel's `MAJOR.MINOR` release, strictly before 7.0.
    pub version: OlderLinuxVersion,
    /// The CPUs that have a committed second record for this older release.
    pub archs: &'static [TargetArch],
    pub why: &'static str,
}
/// The cases of which this says something, and what.
pub fn each<T>(says: impl Fn(&'static Facts) -> Option<T>) -> Vec<(&'static str, T)> {
    let its = cases().filter_map(|facts| Some((facts.case.name, says(facts)?)));
    its.collect()
}
/// The older Linux releases whose answers differ for this case.
pub fn otherwise_on_linux(case: &str) -> &'static [OlderLinux] {
    cases()
        .find(|facts| facts.case.name == case)
        .map_or(&[], |facts| facts.otherwise_on_linux)
}
/// The cases of which this is so.
pub fn names(is_so: impl Fn(&'static Facts) -> bool) -> Vec<&'static str> {
    let its = cases().filter(|facts| is_so(facts));
    its.map(|facts| facts.case.name).collect()
}

/// What single cases may miss, as [`EXCEPTIONS`] has it: each call once, with its cases.
pub fn exceptions() -> Vec<Exception> {
    let mut all: Vec<(Miss, Vec<&'static str>)> = Vec::new();
    for facts in cases() {
        for miss in facts.may_miss {
            match all.iter_mut().find(|(one, _)| one == miss) {
                Some((_, cases)) => cases.push(facts.case.name),
                None => all.push((*miss, vec![facts.case.name])),
            }
        }
    }
    let exception = |(Miss { name, call, why }, cases): (Miss, Vec<&'static str>)| Exception {
        name,
        call,
        why,
        whose: Whose::Cases(cases.leak()),
    };
    all.into_iter().map(exception).collect()
}

/// What the compiler asks of each file, in what the build script writes. A file that fails here stops the build.
pub mod check {
    use super::*;

    /// Whether it's about the program that its file is named after.
    pub const fn is_about(program: &Program, file: &str) -> bool {
        same(program.spec.name.as_bytes(), file.as_bytes())
    }
    /// Whether each case runs this program, and is named after it: `NAME` or `NAME-WHAT`. Records and lists know a case only by its
    /// name, so no two may have the same.
    pub const fn has_its_cases(program: &Program) -> bool {
        let its = program.spec.name.as_bytes();
        let mut at = 0;
        while at < program.cases.len() {
            let case = &program.cases[at].case;
            let name = case.name.as_bytes();
            let is_named = same(name, its)
                || name.len() > its.len() + 1 && begins(name, its) && name[its.len()] == b'-';
            if !is_named || !same(case.program.as_bytes(), its) {
                return false;
            }
            let mut other = 0;
            while other < at {
                if same(name, program.cases[other].case.name.as_bytes()) {
                    return false;
                }
                other += 1
            }
            at += 1
        }
        true
    }
    /// Whether nothing special about it is without a reason.
    pub const fn says_why(program: &Program) -> bool {
        !is_empty(program.only_on_arm64) && have_reasons(program.cases)
    }
    /// The same for cases alone.
    pub const fn have_reasons(cases: &[Facts]) -> bool {
        let mut at = 0;
        while at < cases.len() {
            if !has_reasons(&cases[at]) {
                return false;
            }
            at += 1
        }
        true
    }
    /// The same for a call.
    pub const fn call_says_why(works: &Works) -> bool {
        !works.why.is_empty()
    }
    const fn has_reasons(facts: &Facts) -> bool {
        let due = match facts.due {
            Due::Now | Due::With(_) | Due::AlreadyIn(_) => None,
            Due::Later { why, .. } => Some(why),
        };
        let cpus = match facts.cpus {
            Cpus::Any => None,
            Cpus::One(why) | Cpus::Two(why) => Some(why),
        };
        let stumbles = match facts.stumbles {
            Stumbles::AsTimeAllows => None,
            Stumbles::Everywhere(why)
            | Stumbles::EachPlaceToo(why)
            | Stumbles::AtNight(why)
            | Stumbles::InParts(why)
            | Stumbles::EachKind(why)
            | Stumbles::Nowhere(why) => Some(why),
        };
        let lacks = match facts.lacks {
            None => None,
            Some(Missing { why, .. }) => Some(why),
        };
        if let Some(Container::WithMounts(all, _)) = facts.container
            && !fit_together(all)
        {
            return false;
        }
        let container = match facts.container {
            None => None,
            Some(container) => Some(container.why()),
        };
        let without = match facts.does_without {
            None => None,
            Some(Without { why, .. }) => Some(why),
        };
        let after = match facts.after {
            None => None,
            Some(After { why, .. }) => Some(why),
        };
        let unheard = match facts.unheard {
            None => None,
            Some(NotYetHeard { why, .. }) => Some(why),
        };
        let mut miss = 0;
        while miss < facts.may_miss.len() {
            if facts.may_miss[miss].why.is_empty() {
                return false;
            }
            miss += 1
        }
        let mut older = 0;
        while older < facts.otherwise_on_linux.len() {
            let entry = &facts.otherwise_on_linux[older];
            if entry.version.major() >= 7 || entry.archs.is_empty() || entry.why.is_empty() {
                return false;
            }
            let mut other = 0;
            while other < older {
                let prev = facts.otherwise_on_linux[other].version;
                if entry.version.major() == prev.major() && entry.version.minor() == prev.minor() {
                    return false;
                }
                other += 1
            }
            older += 1
        }
        let all = [
            due,
            cpus,
            stumbles,
            lacks,
            without,
            after,
            unheard,
            facts.otherwise_in_a_child,
            container,
            facts.asks_at_its_start,
            facts.otherwise_on_arm64,
            facts.too_slow_on_soft_arm64,
            facts.may_never_end,
            facts.needs_nothing,
            facts.needs_nothing_on_arm64,
            facts.makes_millions,
        ];
        let mut at = 0;
        while at < all.len() {
            if is_empty(all[at]) {
                return false;
            }
            at += 1
        }
        true
    }
    const fn is_empty(why: Option<&str>) -> bool {
        match why {
            Some(why) => why.is_empty(),
            None => false,
        }
    }
    /// The standard library can't compare in a `const` yet.
    const fn same(one: &[u8], other: &[u8]) -> bool {
        one.len() == other.len() && begins(one, other)
    }
    const fn begins(long: &[u8], short: &[u8]) -> bool {
        if long.len() < short.len() {
            return false;
        }
        let mut at = 0;
        while at < short.len() {
            if long[at] != short[at] {
                return false;
            }
            at += 1
        }
        true
    }
}
