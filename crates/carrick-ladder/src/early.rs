//! Programs of slices that aren't done. **Only those in [`RUN_ALREADY`] are known to pass, and nothing runs the others on
//! carrick.** All that we have of those is what real Linux says to each, so that a slice finds its yardstick ready.
//!
//! Each program says in its [file](crate::facts) for which slice a case is: [`Due`]. When that slice begins, they become `Due::Now`,
//! and must pass. Their records then move from `native/recorded-only` to the others. What is `Due::Later` stays only recorded, and gets
//! the number of the next slice. A case that has waited for that one is then one of its own. Its program then has cases of both
//! kinds, so `what_must_pass_isnt_only_recorded` has to compare cases from there on.
//!
//! `tests/native/early.rs` runs each once on real Linux in every run of the tests, and compares. It does more only for a
//! new record, because that takes minutes: Linux is asked 20 times, and once without each call that the program makes. A
//! record says which program and which runner it was taken with. If either has changed, the test prints a new one and fails.

use crate::facts::{self, Due, Facts, Program};
use crate::programs::{Case, MANUALS, Spec, TargetArch, slice_2};
use carrick_wire::wrong;
use std::sync::LazyLock;

/// What we have for one slice.
#[derive(Debug)]
pub struct Early {
    /// Its number, as `docs/design/linux-tests.md` has it.
    pub slice: u8,
    pub programs: &'static [Spec],
    pub cases: &'static [Case],
    /// The page gives them to this slice, and they aren't here. Each with the reason.
    pub not_ready: &'static [(&'static str, &'static str)],
    /// The cases that ask for something that this slice doesn't bring. Its programs can pass without them, and then this slice isn't early
    /// any more.
    pub later: &'static [Later],
}
/// A case that waits longer than its slice.
#[derive(Debug)]
pub struct Later {
    pub case: &'static str,
    pub until: Until,
    pub why: &'static str,
}
/// Who asks for a case again that waits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Until {
    /// This slice brings what is missing. The case keeps it early, as its own do, and has to pass with them.
    Slice(u8),
    /// No slice has its calls yet. Once carrick has all of them, it has to pass.
    ItsCalls,
    /// Carrick may do without it until somebody's program asks for it. No check can tell when that is.
    AProgramNeedsIt,
}

/// Each slice that has records, and hasn't begun. Once the last one has, this file and its tests go too.
///
/// Slice 4 also counts how much CPU time a process has used. Then `prlimit64` has to hold a limit on that. Until then such a limit is
/// refused if somebody could reach it, so `prlimit64-each` sets one that nobody can. Ask real Linux about one that is reached.
pub static SLICES: LazyLock<[Early; 3]> = LazyLock::new(|| [3, 4, 5].map(Early::from_the_facts));

/// The cases that carrick runs as Linux does, though the rest of their slice isn't there yet. `cases_that_run_already` in
/// `tests/children.rs` holds it to that. They have no image, so a case that opens a file can't be here.
pub static RUN_ALREADY: LazyLock<Vec<&str>> =
    LazyLock::new(|| facts::names(|its| matches!(its.due, facts::Due::AlreadyIn(_))));

/// The cases to which Linux says something else on arm64 than on x86-64. Four ask for calls that only x86-64 has. In
/// `rt_sigaction-traps` Linux tells what the CPU has found wrong, and each CPU has its own way to say that. On arm64 a division by 0
/// is no mistake.
pub static CPUS_DIFFER: LazyLock<Vec<&str>> = LazyLock::new(|| {
    let of = |slice: &Early| {
        facts::names(|its| {
            its.otherwise_on_arm64.is_some() && its.due.slice() == Some(facts::Slice(slice.slice))
        })
    };
    SLICES.iter().flat_map(of).collect()
});

/// Every program that is only recorded, once. One that also has a case that must pass is in `programs::MANUALS`.
pub fn all() -> impl Iterator<Item = &'static Spec> {
    SLICES.iter().enumerate().flat_map(|(at, early)| {
        let before = SLICES[..at].iter().flat_map(|early| early.programs);
        let others: Vec<_> = before.chain(MANUALS.iter()).map(|spec| spec.name).collect();
        early
            .programs
            .iter()
            .filter(move |spec| !others.contains(&spec.name))
    })
}
impl Early {
    /// What the [facts] say of this slice.
    pub fn from_the_facts(slice: u8) -> Early {
        let forgotten = slice == 5 && wrong!(ASliceHasNoList);
        let is_its = |facts: &&Facts| facts.due.slice() == Some(facts::Slice(slice)) && !forgotten;
        let has_one = |program: &&Program| program.cases.iter().any(|facts| is_its(&facts));
        let programs = facts::programs().filter(has_one);
        let later = |facts: &Facts| match facts.due {
            Due::Later { until, why, .. } => Some(Later {
                case: facts.case.name,
                until,
                why,
            }),
            Due::Now | Due::With(_) | Due::AlreadyIn(_) => None,
        };
        let its: Vec<_> = facts::cases().filter(is_its).collect();
        Early {
            slice,
            programs: programs.map(|its| its.spec).collect::<Vec<_>>().leak(),
            cases: its.iter().map(|its| its.case).collect::<Vec<_>>().leak(),
            not_ready: &[],
            later: its
                .iter()
                .filter_map(|its| later(its))
                .collect::<Vec<_>>()
                .leak(),
        }
    }
    /// All its cases on this CPU.
    pub fn cases(&self, arch: TargetArch) -> impl Iterator<Item = &'static Case> {
        let forgotten = |case: &Case| wrong!(EarlyListForgetsOne) && case.name == "openempty";
        let cases = self.cases.iter().filter(move |case| !forgotten(case));
        let must_pass = slice_2(arch).take(usize::from(wrong!(ACaseIsOnBothLists)));
        cases
            .filter(move |case| case.spec().is_for(arch))
            .chain(must_pass)
    }
    /// Its cases that wait, for whom.
    fn waiting(&self, arch: TargetArch) -> impl Iterator<Item = (&'static Case, Until)> {
        self.cases(arch).filter_map(|case| {
            let later = self.later.iter().find(|later| later.case == case.name)?;
            Some((case, later.until))
        })
    }
    /// What has to pass once this slice is there: its own cases that don't wait, and those in `all` that wait for it.
    pub fn has_to_pass(&self, all: &[Early], arch: TargetArch) -> Vec<&'static Case> {
        let is_later = |case: &Case| self.later.iter().any(|later| later.case == case.name);
        let its = self.cases(arch);
        let its = its.filter(|case| !is_later(case) || wrong!(ACaseForLaterCounts));
        let waited = all.iter().flat_map(|early| early.waiting(arch));
        let waited = waited.filter(|&(_, until)| {
            until == Until::Slice(self.slice) && !wrong!(NobodyAsksForItAgain)
        });
        its.chain(waited.map(|(case, _)| case)).collect()
    }
    /// The cases that wait only for their calls.
    pub fn waits_for_calls(&self, arch: TargetArch) -> impl Iterator<Item = &'static Case> {
        let waiting = self.waiting(arch);
        waiting.filter_map(|(case, until)| (until == Until::ItsCalls).then_some(case))
    }
}

/// `docs/design/core.md`, "I'd refuse to add before the first proof".
pub const LOCKS_WITH_AN_OWNER: &str =
    "asks for a `futex` with priority inheritance, and `core.md` has none before the first proof";

/// The files of the image that these programs run in, beside the programs themselves. Docker adds `/etc/hostname`,
/// `/etc/hosts` and `/etc/resolv.conf`, and mounts `/dev`, `/proc` and `/sys`. Nobody can change any of it.
pub const FOLDERS: &[&str] = &[
    "bin",
    "etc",
    "tmp",
    "usr",
    "var",
    "var/cache",
    "var/cache/apt",
];
/// Path and text. Like all that is in the image, they have mode 755.
pub const TEXTS: &[(&str, &str)] = &[(
    "etc/passwd",
    "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n",
)];
/// Path, and which of our programs is there. `nothing` stands for programs that only have to exist or to end well.
pub const PROGRAMS: &[(&str, &str)] = &[("bin/sh", "nothing"), ("bin/true", "nothing")];
/// How the machine is called.
pub const HOSTNAME: &str = "carrick";
/// What Docker's `/etc/hosts` says beside `localhost`: Debian gives a machine's own name this address too.
pub const HOSTS: &str = "carrick:127.0.1.1";
/// An address that nobody has: RFC 5737.
pub const DNS: &str = "192.0.2.1";
