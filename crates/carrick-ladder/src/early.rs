//! Programs of slices that haven't begun. **None of them is known to pass, and nothing here runs them on carrick.** All
//! that we have is what real Linux says to each, so that a slice finds its yardstick ready.
//!
//! When a slice begins, its programs move to `programs::SLICE_N`, the list of what must pass. Their records then move
//! from `native/recorded-only` to the others.
//!
//! `tests/native/early.rs` runs each once on real Linux in every run of the tests, and compares. It does more only for a
//! new record, because that takes minutes: Linux is asked 20 times, and once without each call that the program makes. A
//! record says which program and which runner it was taken with. If either has changed, the test prints a new one and fails.

use crate::programs::{Archive, Case, Spec, TargetArch, in_archive};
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
}

/// Each slice that has records, and hasn't begun.
pub const SLICES: &[Early] = &[SLICE_3, SLICE_5];

/// The cases to which Linux says something else on arm64 than on x86-64.
pub const CPUS_DIFFER: &[&str] = &[];

/// A call, and its number on each CPU that has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Number {
    pub x86_64: Option<u32>,
    pub aarch64: Option<u32>,
}
impl Number {
    pub fn on(self, arch: TargetArch) -> Option<u32> {
        match arch {
            TargetArch::X86_64 => self.x86_64,
            TargetArch::Aarch64 => self.aarch64,
        }
    }
}
const fn both(x86_64: u32, aarch64: u32) -> Number {
    Number {
        x86_64: Some(x86_64),
        aarch64: Some(aarch64),
    }
}
/// `exit` and `exit_group`. Nobody can notice that they were refused: the C library just asks again, for ever.
pub const NEVER_RETURN: &[Number] = &[both(60, 93), both(231, 94)];

/// A call that a program may miss without saying so.
#[derive(Clone, Copy, Debug)]
pub struct Exception {
    pub call: Number,
    pub why: &'static str,
    /// Only these cases may, or if this is empty, all.
    pub cases: &'static [&'static str],
}
const fn all_may(call: Number, why: &'static str) -> Exception {
    Exception {
        call,
        why,
        cases: &[],
    }
}
/// Every other call that a program makes is there because the program asks something. If Linux refuses it, and the program
/// still prints its record, then the record would also be right for a kernel that can't do it.
pub const NEEDNT_BE_NOTICED: &[Exception] = &[
    all_may(both(218, 96), "set_tid_address, before `main`"),
    all_may(both(131, 132), "sigaltstack, before `main` and behind it"),
    all_may(
        both(14, 135),
        "rt_sigprocmask, in the C library's `fork` and `abort`",
    ),
    all_may(both(12, 214), "brk: the C library's heap then takes `mmap`"),
    all_may(both(11, 215), "munmap, of what isn't needed any more"),
    all_may(both(3, 57), "close, of what isn't needed any more"),
    all_may(
        both(72, 25),
        "fcntl: the C library's `open` says once more that a file closes on exec",
    ),
    Exception {
        call: both(5, 80),
        why: "fstat: the standard library asks how long a file is, only to have enough room",
        cases: &["etchostnamefile"],
    },
    Exception {
        call: both(302, 261),
        why: "prlimit64: the C library then asks with the older `getrlimit`",
        cases: &["recursionguard", "rlimitnofile"],
    },
    Exception {
        call: both(202, 98),
        why: "futex: where the C library waits for a lock or for a thread, it then asks again and again",
        cases: &[
            "preemptsigstorm",
            "procsignalmask",
            "procsignalmulti",
            "sigsuspendxthread",
            "sigwaitthread",
            "xthreadsig",
        ],
    },
    Exception {
        call: both(186, 178),
        why: "gettid: the standard library wants it for a lock, and is content with any number",
        cases: &[
            "mtsigrelease",
            "procsignalmask",
            "procsignalmulti",
            "sigwaitthread",
        ],
    },
    Exception {
        call: both(102, 174),
        why: "getuid: the C library puts it into the signal, and nobody looks at it there",
        cases: &["killrt", "rtsigtimedwaitsiginfo", "sigqueueusr1"],
    },
    Exception {
        call: both(35, 101),
        why: "nanosleep, which only gives others the time to go wrong",
        cases: &[
            "killreap",
            "killrt",
            "mtsigrelease",
            "signalexit",
            "sigqueueusr1",
            "xthreadsig",
        ],
    },
    Exception {
        call: Number {
            x86_64: Some(34),
            aarch64: None,
        },
        why: "pause: the program then asks again and again until its signal comes",
        cases: &["killreap", "mtsigrelease", "signalexit"],
    },
    Exception {
        call: both(219, 128),
        why: "restart_syscall: Linux makes it itself, after a signal in a sleep that nobody measures",
        cases: &["preemptsigstorm"],
    },
    Exception {
        call: both(24, 124),
        why: "sched_yield, which only lets others go first",
        cases: &["sigchld"],
    },
    Exception {
        call: Number {
            x86_64: Some(289),
            aarch64: None,
        },
        why: "signalfd4: the C library then takes the older `signalfd`, which arm64 doesn't have",
        cases: &["eventfdsignalmatrix", "signalfdread"],
    },
];
/// Whether this case may print its record on a Linux without this call.
pub fn needs_no_notice(case: &str, call: u32, arch: TargetArch) -> bool {
    let its = |cases: &[&str]| cases.is_empty() || cases.contains(&case);
    let mut exceptions = NEEDNT_BE_NOTICED.iter();
    exceptions.any(|one| one.call.on(arch) == Some(call) && its(one.cases))
        || wrong!(NobodyNeedsItsCalls)
}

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
}

const fn three(name: &'static str) -> Spec {
    in_archive(name, Archive("std-slice3"))
}
const SLICE_3: Early = Early {
    slice: 3,
    programs: &[
        three("accessx"),
        three("closedstdio"),
        three("devnullseek"),
        three("dirfdnotdir"),
        three("etchostnamefile"),
        three("execfatalstatus"),
        three("execvenonutf8"),
        three("forkserial"),
        three("hugepage"),
        three("linuxsysinfo"),
        three("mapfixed"),
        three("mapfixedfork"),
        three("mmaptrimprotect"),
        three("mmapv8align"),
        three("mremapgrow"),
        three("openempty"),
        three("prctldumpable"),
        three("recursionguard"),
        three("rlimitasdata"),
        three("rlimitnofile"),
        three("rosharedbus"),
        three("selfhostnameresolve"),
    ],
    cases: &[
        Case::plain("accessx"),
        Case::plain("closedstdio"),
        Case::plain("devnullseek"),
        Case::plain("dirfdnotdir"),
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
        Case::plain("linuxsysinfo"),
        Case::plain("mapfixed"),
        Case::plain("mapfixedfork"),
        Case::plain("mmaptrimprotect"),
        Case::plain("mmapv8align"),
        Case::plain("mremapgrow"),
        Case::plain("openempty"),
        Case::plain("prctldumpable"),
        Case::plain("recursionguard"),
        Case::plain("rlimitasdata"),
        Case::plain("rlimitnofile"),
        Case::plain("rosharedbus"),
        Case::plain("selfhostnameresolve"),
    ],
    not_ready: &[],
};

/// Whoever writes one of these anew hasn't read the old one.
const ANEW: &str = "it is left out, to be written anew from the manual pages";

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
        five_a("signals"),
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
        Case::plain("signals"),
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
