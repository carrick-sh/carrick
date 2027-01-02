//! Programs of slices that aren't done. **Only those in [`RUN_ALREADY`] are known to pass.** Of the others we have what real Linux says to
//! each, so that a slice finds its yardstick ready. `tests/slice3.rs` runs the known ones of every slice on carrick, and of slice 3 the others
//! too: it wants that they still differ.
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
use crate::images::Official;
use crate::programs::{self, Case, Files, MANUALS, Spec, TargetArch, slice_2};
use carrick_wire::wrong;
use std::{collections::BTreeSet, io, sync::LazyLock, time::Duration};

/// What programs find beside themselves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Image {
    /// Next to nothing: [`FOLDERS`], [`TEXTS`] and [`PROGRAMS`]. Docker adds `/etc/hostname`, `/etc/hosts` and `/etc/resolv.conf`.
    Small,
    /// All that a path can meet: [`yardstick`](crate::yardstick).
    Yardstick,
    /// Somebody else's: [`images`](crate::images). Our programs are in its folder `carrick`.
    Official(Official),
}

/// What we have for one slice, in one image. A slice may have more than one of these.
#[derive(Debug)]
pub struct Early {
    /// Its number, as `docs/design/linux-tests.md` has it.
    pub slice: u8,
    pub image: Image,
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

/// Each slice that has records and isn't done, once for each image. Of slice 3, whatever runs in [`Image::Small`] has to pass by now, and
/// is no longer here. Once nothing is left, this file and its tests go too.
///
/// Slice 4 also counts how much CPU time a process has used. Then `prlimit64` has to hold a limit on that. Until then such a limit is
/// refused if somebody could reach it, so `prlimit64-each` sets one that nobody can. Ask real Linux about one that is reached.
pub static SLICES: LazyLock<[Early; 10]> = LazyLock::new(|| {
    let all = [
        (3, Image::Yardstick),
        (3, Image::Official(Official::Debian)),
        (3, Image::Official(Official::Alpine)),
        (4, Image::Small),
        (5, Image::Small),
        (6, Image::Small),
        (6, Image::Official(Official::Debian)),
        (6, Image::Official(Official::Alpine)),
        (7, Image::Small),
        (8, Image::Small),
    ];
    all.map(|(slice, image)| Early::from_the_facts(slice, image))
});

/// The slices whose cases all run on carrick, whatever comes of it: `tests/slice3.rs`. It says itself when one does what Linux does. For
/// the others, `a_slice_whose_calls_are_here_isnt_early` can only go by the calls that they make.
pub const TRIED: &[u8] = &[3, 4, 5];
/// The cases that carrick runs as Linux does, though the rest of their slice isn't there yet. `tests/slice3.rs` runs each
/// of them in its image, whatever its slice, and holds it to that. Of the others in [`TRIED`] it wants that they still miss a call.
pub static RUN_ALREADY: LazyLock<Vec<&str>> =
    LazyLock::new(|| facts::names(|its| matches!(its.due, facts::Due::AlreadyIn(_))));

/// Is that what has to come of a case that `tests/slice3.rs` runs on carrick? If not, this says why.
///
/// `same` is whether it did what Linux does. `unknown` is how many calls it made that nobody has written, and `left` how many frames,
/// pieces of the heap and stacks are still out behind it.
pub fn verdict(
    runs_already: bool,
    same: Result<(), String>,
    unknown: u64,
    left: [u64; 3],
) -> Result<(), String> {
    match (same, runs_already) {
        // Many programs go on without an answer, and print the same.
        (Ok(()), true) if unknown != 0 && !wrong!(AnUnknownCallIsFine) => {
            Err(format!("{unknown} calls that carrick doesn't know"))
        }
        (Ok(()), true) if left == [0; 3] => Ok(()),
        (Ok(()), true) => Err(format!("{left:?} frames, pieces and stacks")),
        (Ok(()), false) => Err(String::from("it runs already")),
        (Err(why), known) if known || unknown == 0 => Err(why),
        (Err(_), _) => Ok(()),
    }
}
/// The CPU that runs carrick's programs in this build.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunsOn {
    /// Our own arm64 CPU, in software. On arm64 Linux it's the only one.
    OurArmCpu,
    AnyOther,
}
impl RunsOn {
    pub const HERE: RunsOn = if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        RunsOn::OurArmCpu
    } else {
        RunsOn::AnyOther
    };
}
/// How long `tests/slice3.rs` waits for one case before it says that it hangs. That is far longer than any of them takes, but for `starts`.
///
/// `starts` starts 4,000 programs, and that number is what it checks. Our own arm64 CPU needs about 62 s for it on the slower ones of GitHub's
/// machines (#5490), and half of the longer time is still left then. No other case has this time, and `starts` has it on no other CPU.
pub fn hangs_after(case: &Case, on: RunsOn) -> Duration {
    let is_starts = case.name == "starts" || wrong!(AnyCaseHasLonger);
    let is_slow = on == RunsOn::OurArmCpu || wrong!(StartsHasLongerAnywhere);
    if is_starts && is_slow && !wrong!(StartsHasNoLonger) {
        Duration::from_secs(120)
    } else {
        Duration::from_secs(60)
    }
}
/// Does `tests/slice3.rs` run this case? If it runs already, it has to stay so in any slice.
pub fn is_run(facts: &Facts) -> bool {
    match facts.due {
        Due::AlreadyIn(slice) => slice == facts::Slice(3) || !wrong!(OnlyATriedSliceIsRun),
        Due::With(slice) => TRIED.contains(&slice.0),
        // Those that must pass have tests of their own.
        Due::Now | Due::Later { .. } => false,
    }
}

/// The cases to which Linux says something else on arm64 than on x86-64. The file of each says why.
pub static CPUS_DIFFER: LazyLock<Vec<&str>> =
    LazyLock::new(|| SLICES.iter().flat_map(Early::differ).collect());

/// Every program that is only recorded, once. One that also has a case that must pass is in `programs::MANUALS`.
static ALL: LazyLock<Vec<&'static Spec>> = LazyLock::new(|| {
    let mut seen: BTreeSet<&'static str> = MANUALS.iter().map(|spec| spec.name).collect();
    let mut out = Vec::new();
    for early in SLICES.iter() {
        for spec in early.programs {
            if !seen.contains(spec.name) {
                out.push(spec);
            }
        }
        seen.extend(early.programs.iter().map(|spec| spec.name));
    }
    out
});

pub fn all() -> impl Iterator<Item = &'static Spec> {
    ALL.iter().copied()
}
impl Early {
    /// Is this case one of its own?
    fn has(&self, facts: &Facts) -> bool {
        facts.due.slice() == Some(facts::Slice(self.slice))
            && facts.case.files.image() == self.image
    }
    fn differ(&self) -> impl Iterator<Item = &'static str> {
        let its = facts::cases().filter(|its| self.has(its));
        its.filter(|its| its.otherwise_on_arm64.is_some())
            .map(|its| its.case.name)
    }
    /// What the [facts] say of this slice, in this image.
    pub fn from_the_facts(slice: u8, image: Image) -> Early {
        let forgotten = slice == 5 && wrong!(ASliceHasNoList);
        let is_its = |facts: &&Facts| {
            facts.due.slice() == Some(facts::Slice(slice))
                && facts.case.files.image() == image
                && !forgotten
        };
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
            image,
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
        let forgotten = |case: &Case| wrong!(EarlyListForgetsOne) && case.name == "clockgetres";
        let cases = self.cases.iter().filter(move |case| !forgotten(case));
        let must_pass = slice_2(arch).take(usize::from(wrong!(ACaseIsOnBothLists)));
        cases
            .filter(move |case| case.ours().is_none_or(|spec| spec.is_for(arch)))
            .chain(must_pass)
    }
    /// Those of them that `tests/slice3.rs` runs: [`is_run`].
    pub fn run(&self, arch: TargetArch) -> impl Iterator<Item = &'static Case> {
        let run = facts::names(is_run);
        self.cases(arch)
            .filter(move |case| run.contains(&case.name))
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

/// The files of [`Image::Small`], beside the programs themselves. A case that must pass gets them if it says so:
/// [`Files`](crate::programs::Files). Docker adds `/etc/hostname`, `/etc/hosts` and `/etc/resolv.conf`, and mounts `/dev`, `/proc` and
/// `/sys`, in every image. Nobody can change any of it.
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
/// What of this image the case's program names, though its facts say that it asks for no file ([`Files::NotAsked`]). Then carrick would run
/// it without one, and it would hear that its file is missing. Nobody starts a machine for that: the path stands in the program's own bytes.
pub fn names_without_an_image(case: &Case, arch: TargetArch) -> io::Result<Vec<&'static str>> {
    let Some(program) = case.ours().filter(|_| case.files == Files::NotAsked) else {
        return Ok(Vec::new());
    };
    let bytes = programs::committed_bytes(program, arch)?;
    let text = String::from_utf8_lossy(&bytes);
    let texts = TEXTS.iter().map(|(path, _)| *path);
    // The standard library names the shell in programs that never ask for it.
    let others = PROGRAMS.iter().map(|(path, _)| *path);
    let files = texts.chain(others.filter(|path| *path != "bin/sh"));
    let is_named =
        |path: &&str| text.contains(&format!("/{path}")) && !wrong!(NobodyLooksForAnImage);
    Ok(files.filter(is_named).collect())
}
/// How the machine is called.
pub const HOSTNAME: &str = "carrick";
/// What Docker's `/etc/hosts` says beside `localhost`: Debian gives a machine's own name this address too.
pub const HOSTS: &str = "carrick:127.0.1.1";
/// An address that nobody has: RFC 5737.
pub const DNS: &str = "192.0.2.1";

#[cfg(test)]
mod tests {
    use super::{RunsOn, hangs_after, verdict};
    use crate::facts::cases;
    use std::time::Duration;

    /// Whoever wants more time for another case changes this too, and says why.
    #[test]
    fn only_starts_has_longer_and_only_on_our_arm_cpu() {
        let longer = |on| {
            let all = cases().map(|its| (its.case.name, hangs_after(&its.case, on)));
            let longer = all.filter(|(_, time)| *time != Duration::from_secs(60));
            longer.collect::<Vec<_>>()
        };
        let starts = [("starts", Duration::from_secs(120))];
        assert_eq!(longer(RunsOn::OurArmCpu), starts, "who has longer there");
        assert_eq!(longer(RunsOn::AnyOther), [], "who has longer elsewhere");
        // It has the time for as many as that, and fewer would check less.
        let starts = cases().find(|its| its.case.name == "starts");
        let args = starts.expect("it's a case").case.args;
        assert_eq!(args.first(), Some(&"4000"), "how many it starts");
    }

    /// The official images' programs run on carrick only at night. So this is what a pull request has of the rule.
    #[test]
    fn whatever_runs_makes_no_unknown_call() {
        const NOTHING: [u64; 3] = [0; 3];
        let differs = || Err(String::from("not as on Linux"));
        for (what, runs_already, same, unknown, left, is_right) in [
            ("one that runs", true, Ok(()), 0, NOTHING, true),
            (
                "one that runs, with an unknown call",
                true,
                Ok(()),
                1,
                NOTHING,
                false,
            ),
            (
                "one that runs, and leaves a frame",
                true,
                Ok(()),
                0,
                [1, 0, 0],
                false,
            ),
            ("one that ran", true, differs(), 0, NOTHING, false),
            (
                "one that ran, with an unknown call",
                true,
                differs(),
                1,
                NOTHING,
                false,
            ),
            (
                "one that nobody knew to run",
                false,
                Ok(()),
                0,
                NOTHING,
                false,
            ),
            (
                "one that still lacks a call",
                false,
                differs(),
                1,
                NOTHING,
                true,
            ),
            (
                "one that lacks nothing",
                false,
                differs(),
                0,
                NOTHING,
                false,
            ),
        ] {
            let says = verdict(runs_already, same, unknown, left);
            assert_eq!(says.is_ok(), is_right, "{what}: {says:?}");
        }
    }
}
