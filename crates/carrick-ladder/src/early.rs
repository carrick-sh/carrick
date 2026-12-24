//! Programs of slices that haven't begun. **None of them is known to pass, and nothing here runs them on carrick.** All
//! that we have is what real Linux says to each, so that a slice finds its yardstick ready.
//!
//! When a slice begins, its programs move to `programs::SLICE_N`, the list of what must pass. Their records then move
//! from `native/recorded-only` to the others. What is [`Early::later`] stays only recorded.
//!
//! `tests/native/early.rs` runs each once on real Linux in every run of the tests, and compares. It does more only for a
//! new record, because that takes minutes: Linux is asked 20 times, and once without each call that the program makes. A
//! record says which program and which runner it was taken with. If either has changed, the test prints a new one and fails.

use crate::programs::{Archive, Case, Spec, TargetArch, in_archive, linux};
use carrick_wire::wrong;
use std::collections::BTreeSet;

/// What we have for one slice.
#[derive(Debug)]
pub struct Early {
    /// Its number, as `docs/design/linux-tests.md` has it.
    pub slice: u8,
    pub programs: &'static [Spec],
    pub cases: &'static [Case],
    /// The page gives them to this slice, and they aren't here. Each with the reason.
    pub not_ready: &'static [(&'static str, &'static str)],
    /// The cases that ask for something that this slice doesn't bring, each with the reason. Its programs can pass without them, and then
    /// this slice isn't early any more.
    pub later: &'static [(&'static str, &'static str)],
}

/// Each slice that has records, and hasn't begun. Once the last one has, this file and its tests go too.
pub const SLICES: &[Early] = &[SLICE_3, SLICE_4, SLICE_5];

/// The cases to which Linux says something else on arm64 than on x86-64.
pub const CPUS_DIFFER: &[&str] = &[];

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
    /// The calls that keep this slice early: `calls_of` says which ones each case makes, and `ours` which ones carrick has.
    pub fn missing(
        &self,
        arch: TargetArch,
        ours: &BTreeSet<u32>,
        calls_of: impl Fn(&Case) -> Vec<u32>,
    ) -> BTreeSet<u32> {
        let is_later = |case: &Case| self.later.iter().any(|(name, _)| *name == case.name);
        let its = self.cases(arch);
        its.filter(|case| !is_later(case) || wrong!(ACaseForLaterCounts))
            .flat_map(calls_of)
            .filter(|call| !ours.contains(call))
            .collect()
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
        three("closedstdio"),
        three("devnullseek"),
        three("etchostnamefile"),
        three("execfatalstatus"),
        three("execvenonutf8"),
        three("forkserial"),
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
        (
            "advice-children",
            "asks for `DONTFORK` and `WIPEONFORK`, which carrick gets once a program needs them",
        ),
        ("advice-rare", "calls `mlock`, and no slice has that yet"),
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

const fn five_a(name: &'static str) -> Spec {
    in_archive(name, Archive("std-slice5a"))
}
const SLICE_5: Early = Early {
    slice: 5,
    programs: &[
        five_a("bsd_signal_xlate"),
        five_a("eventfdsignalmatrix"),
        five_a("execsig"),
        five_a("faultaddr"),
        five_a("itimerprofidle"),
        five_a("killreap"),
        five_a("killrt"),
        five_a("mtsigrelease"),
        five_a("nanosleeprem"),
        five_a("pendingunblock"),
        five_a("pidnsinitsig"),
        five_a("preemptsigstorm"),
        five_a("procsignalmask"),
        five_a("procsignalmulti"),
        five_a("rtsigtimedwaitsiginfo"),
        five_a("saresethand"),
        five_a("selfraise"),
        five_a("sigchld"),
        five_a("siginfo"),
        five_a("signalexit"),
        five_a("signalfdread"),
        five_a("signalcalls"),
        five_a("sigpairrace"),
        five_a("sigqueueusr1"),
        five_a("sigreenter"),
        five_a("sigstopjobcontrol"),
        five_a("sigsuspendxthread"),
        five_a("sigunblockpending"),
        five_a("sigwaitalarm"),
        five_a("sigwaitmatrix"),
        five_a("sigwaitthread"),
        five_a("xprocsigign"),
        five_a("xthreadsig"),
    ],
    cases: &[
        Case::plain("bsd_signal_xlate"),
        Case::plain("eventfdsignalmatrix"),
        Case::plain("execsig"),
        Case::plain("faultaddr"),
        Case::plain("itimerprofidle"),
        Case::plain("killreap"),
        Case::plain("killrt"),
        Case::plain("mtsigrelease"),
        Case::plain("nanosleeprem"),
        Case::plain("pendingunblock"),
        Case::plain("pidnsinitsig"),
        Case::plain("preemptsigstorm"),
        Case::plain("procsignalmask"),
        Case::plain("procsignalmulti"),
        Case::plain("rtsigtimedwaitsiginfo"),
        Case::plain("saresethand"),
        Case::plain("selfraise"),
        Case::plain("sigchld"),
        Case::plain("siginfo"),
        Case::plain("signalexit"),
        Case::plain("signalfdread"),
        Case::plain("signalcalls"),
        Case::plain("sigpairrace"),
        Case::plain("sigqueueusr1"),
        Case::plain("sigreenter"),
        Case::plain("sigstopjobcontrol"),
        Case::plain("sigsuspendxthread"),
        Case::plain("sigunblockpending"),
        Case::plain("sigwaitalarm"),
        Case::plain("sigwaitmatrix"),
        Case::plain("sigwaitthread"),
        Case::plain("xprocsigign"),
        Case::plain("xthreadsig"),
    ],
    not_ready: &[
        ("abortdeath", ANEW),
        ("alarmretval", ANEW),
        ("blockingpipewrite", LATER),
        ("brkbeyondbreak", LATER),
        ("childrusage", LATER),
        ("childsubreaper", LATER),
        ("clone3exithandled", ANEW),
        ("clone3pidfdsig", ANEW),
        ("clone3signalflight", ANEW),
        ("cloneexithandled", ANEW),
        ("cloneexitsig", LATER),
        ("epollclosenodel", LATER),
        ("epolletblockedhup", LATER),
        ("epolletchildhup", LATER),
        ("epolletmanyhup", LATER),
        ("epolletpipeeof", LATER),
        ("epollexclusive", ANEW),
        ("epollforkeventfd", LATER),
        ("epollinmemwake", LATER),
        ("epollstaledel", LATER),
        ("epollstopcont", LATER),
        ("epollzoneclose", LATER),
        ("epollzoneeintr", LATER),
        ("epollzonepingpong", LATER),
        ("epollzonesigmask", LATER),
        ("epollzonetimeout", LATER),
        ("epollzonetrigger", LATER),
        ("execvereset", LATER),
        ("forkchildkernelcow", LATER),
        ("forkexecstorm", LATER),
        ("forkprotectexec", LATER),
        ("forksigwalk", ANEW),
        ("forksleepfork", LATER),
        ("futexcheckpointexit", ANEW),
        ("futexforkrequeue", ANEW),
        ("futexforkwakegroups", ANEW),
        ("futexwaiterstates", ANEW),
        ("itimer", ANEW),
        ("killchld", ANEW),
        ("killfault", ANEW),
        ("killgroup", ANEW),
        ("killtarget", ANEW),
        ("maskfork", LATER),
        ("mprotectexec", ANEW),
        ("mremapshrink", ANEW),
        ("mtforkcorrupt", LATER),
        ("nativebrk", LATER),
        ("nxwritableimage", LATER),
        ("pauseeintr", ANEW),
        ("pauseinterrupt2", ANEW),
        ("pidnswait", LATER),
        ("pipelargewrite", LATER),
        ("pollevent", LATER),
        ("ppollunblock", LATER),
        ("procladder", LATER),
        ("procladder_mt", LATER),
        ("proclife", LATER),
        ("procselfstatleader", ANEW),
        ("procstat", ANEW),
        ("procstatstate", LATER),
        ("ringclockchild", LATER),
        ("roprotect", LATER),
        ("rtsigqueueinfo", ANEW),
        ("rtsigqueueinfoxthread", ANEW),
        ("selectnfds", ANEW),
        ("selecttimeout", ANEW),
        ("setpgidparentgroup", LATER),
        ("shmnestedfork", ANEW),
        ("sigactionresetinfo", ANEW),
        ("sigbadstack", ANEW),
        ("signalfd4", ANEW),
        ("sigpipewrite", ANEW),
        ("sigtimedwaitintr", ANEW),
        ("sigwaitblock", ANEW),
        ("tgsigqueue", ANEW),
        ("threadstatstate", ANEW),
        ("timeclock", LATER),
        ("timeschildren", LATER),
        ("tlbibroadcast", LATER),
        ("vforkpid", LATER),
        ("waitidspec", ANEW),
        ("waitrestart", ANEW),
        ("waitsiblingsigchld", ANEW),
        ("windowcoherence", LATER),
        ("xsignal", ANEW),
    ],
    later: &[],
};
/// Slice 5 has too many programs for one review.
const LATER: &str = "it comes with one of the next pull requests";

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
