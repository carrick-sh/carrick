//! Programs of slices that haven't begun. **None of them is known to pass, and nothing here runs them on carrick.** All
//! that we have is what real Linux says to each, so that a slice finds its yardstick ready.
//!
//! When a slice begins, its programs move to `programs::SLICE_N`, the list of what must pass. Their records then move
//! from `native/recorded-only` to the others. What is [`Early::later`] stays only recorded,
//! and moves to the entry of the next slice. A case that has waited for that one is then one of its own, and the others stay in
//! its `later`. Their program is on both lists then, so `what_must_pass_isnt_only_recorded` has to compare cases from there on.
//!
//! `tests/native/early.rs` runs each once on real Linux in every run of the tests, and compares. It does more only for a
//! new record, because that takes minutes: Linux is asked 20 times, and once without each call that the program makes. A
//! record says which program and which runner it was taken with. If either has changed, the test prints a new one and fails.

use crate::programs::{Archive, Case, Spec, TargetArch, in_archive, linux};
use carrick_wire::wrong;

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
pub const SLICES: &[Early] = &[SLICE_3, SLICE_4];

/// The cases to which Linux says something else on arm64 than on x86-64: only that has `time`.
pub const CPUS_DIFFER: &[&str] = &["clocks-older"];

/// Every program that is only recorded.
pub fn all() -> impl Iterator<Item = &'static Spec> {
    SLICES.iter().flat_map(|early| early.programs)
}
impl Early {
    /// All its cases on this CPU.
    pub fn cases(&self, arch: TargetArch) -> impl Iterator<Item = &'static Case> {
        let forgotten = |case: &Case| wrong!(EarlyListForgetsOne) && case.name == "openempty";
        let cases = self.cases.iter().filter(move |case| !forgotten(case));
        cases.filter(move |case| case.spec().is_for(arch))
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

/// One of the old carrick's. The others of slice 3 are written from the manual pages, as those in `programs::MANUALS` are.
const fn three(name: &'static str) -> Spec {
    in_archive(name, Archive("std-slice3"))
}
const SLICE_3: Early = Early {
    slice: 3,
    programs: &[
        three("accessx"),
        linux("advice"),
        linux("clocks"),
        three("closedstdio"),
        three("devnullseek"),
        three("etchostnamefile"),
        three("execfatalstatus"),
        three("execvenonutf8"),
        three("forkserial"),
        linux("forks_like_glibc"),
        three("hugepage"),
        three("mapfixed"),
        three("mapfixedfork"),
        three("mmaptrimprotect"),
        three("mmapv8align"),
        linux("moves"),
        three("mremapgrow"),
        linux("newfstatat"),
        three("openempty"),
        linux("prctl"),
        three("recursionguard"),
        three("rlimitasdata"),
        three("rlimitnofile"),
        three("rosharedbus"),
        three("selfhostnameresolve"),
        linux("sysinfo"),
    ],
    cases: &[
        Case::plain("accessx"),
        Case::plain("advice"),
        Case {
            name: "advice-children",
            args: &["children"],
            ..Case::plain("advice")
        },
        Case {
            name: "advice-rare",
            args: &["rare"],
            ..Case::plain("advice")
        },
        Case::plain("clocks"),
        Case {
            name: "clocks-cpu-time",
            args: &["cpu-time"],
            ..Case::plain("clocks")
        },
        Case {
            name: "clocks-older",
            args: &["older"],
            ..Case::plain("clocks")
        },
        Case::plain("closedstdio"),
        Case::plain("devnullseek"),
        Case::plain("etchostnamefile"),
        Case::plain("execfatalstatus"),
        Case::plain("execvenonutf8"),
        Case::plain("forkserial"),
        // Only so does the parent write between two forks.
        Case {
            name: "forkserial-dirty",
            args: &["dirty"],
            ..Case::plain("forkserial")
        },
        Case::plain("forks_like_glibc"),
        Case::plain("hugepage"),
        Case::plain("mapfixed"),
        Case::plain("mapfixedfork"),
        Case::plain("mmaptrimprotect"),
        Case::plain("mmapv8align"),
        Case::plain("moves"),
        Case::plain("mremapgrow"),
        Case::plain("newfstatat"),
        Case::plain("openempty"),
        Case::plain("prctl"),
        Case {
            name: "prctl-capabilities",
            args: &["capabilities"],
            ..Case::plain("prctl")
        },
        Case {
            name: "prctl-family",
            args: &["family"],
            ..Case::plain("prctl")
        },
        Case {
            name: "prctl-memory",
            args: &["memory"],
            ..Case::plain("prctl")
        },
        Case::plain("recursionguard"),
        Case::plain("rlimitasdata"),
        Case::plain("rlimitnofile"),
        Case::plain("rosharedbus"),
        Case::plain("selfhostnameresolve"),
        Case::plain("sysinfo"),
    ],
    not_ready: &[],
    later: &[
        Later {
            case: "advice-children",
            until: Until::AProgramNeedsIt,
            why: "it asks for `DONTFORK` and `WIPEONFORK`",
        },
        Later {
            case: "advice-rare",
            until: Until::ItsCalls,
            why: "it calls `mlock`",
        },
        Later {
            case: "clocks-cpu-time",
            until: Until::Slice(4),
            why: "it needs a count of what each thread has worked",
        },
        Later {
            case: "clocks-older",
            until: Until::ItsCalls,
            why: "it calls `gettimeofday` and `time`",
        },
    ],
};

const fn four(name: &'static str) -> Spec {
    in_archive(name, Archive("std-slice4"))
}
const ANEW: &str = "it is left out, to be written anew from the manual pages";
const SLICE_4: Early = Early {
    slice: 4,
    programs: &[
        four("altstacktid"),
        four("clockgetres"),
        four("clonefsumask"),
        four("execpipe"),
        four("exitgroupmainthreads"),
        four("exitgroupthreads"),
        four("forkcowwaitoutput"),
        four("forkexecpthread"),
        four("forkfpreclaim"),
        four("forkstackstorm"),
        four("futexdeadline"),
        four("futexrealtime"),
        four("manythreads"),
        four("mtidlesleep"),
        four("pidnsinitreap"),
        four("pidnsorphanreap"),
        four("procladder_mixed"),
        four("reparenttoinit"),
        four("schedaffinitysibling"),
        four("schedaffinitythreads"),
        four("sharedanonfutexfork"),
        four("stackgrowmain"),
        four("threadbarrier"),
        four("threadrecycle"),
        four("threadspawn"),
        four("tlsswitch"),
        four("vforkexecthread"),
        four("vforkvmshare"),
        four("waitidcputime"),
    ],
    cases: &[
        Case::plain("altstacktid"),
        Case::plain("clockgetres"),
        Case::plain("clonefsumask"),
        Case::plain("execpipe"),
        Case::plain("exitgroupmainthreads"),
        Case::plain("exitgroupthreads"),
        Case::plain("forkcowwaitoutput"),
        Case::plain("forkexecpthread"),
        Case::plain("forkfpreclaim"),
        Case::plain("forkstackstorm"),
        Case::plain("futexdeadline"),
        Case::plain("futexrealtime"),
        Case::plain("manythreads"),
        Case::plain("mtidlesleep"),
        Case::plain("pidnsinitreap"),
        Case::plain("pidnsorphanreap"),
        Case::plain("procladder_mixed"),
        Case::plain("reparenttoinit"),
        Case::plain("schedaffinitysibling"),
        Case::plain("schedaffinitythreads"),
        Case::plain("sharedanonfutexfork"),
        Case::plain("stackgrowmain"),
        Case::plain("threadbarrier"),
        Case::plain("threadrecycle"),
        Case::plain("threadspawn"),
        Case::plain("tlsswitch"),
        Case::plain("vforkexecthread"),
        Case::plain("vforkvmshare"),
        Case::plain("waitidcputime"),
    ],
    not_ready: &[
        ("clocknanosleepcpu", ANEW),
        ("clone3args", ANEW),
        ("clonebasic", ANEW),
        ("futexextra", ANEW),
        ("futexprivatewakeexact", ANEW),
        ("futexrequeue", ANEW),
        ("futexwakeexact", ANEW),
    ],
    later: &[],
};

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
