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
pub const CPUS_DIFFER: &[&str] = &["nativebrk"];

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
        cases: &["etchostnamefile", "procstatstate"],
    },
    Exception {
        call: both(302, 261),
        why: "prlimit64: the C library then asks with the older `getrlimit`",
        cases: &["recursionguard", "rlimitnofile"],
    },
    Exception {
        call: both(230, 115),
        why: "clock_nanosleep: a thread is asleep when the program ends, or hasn't got that far",
        cases: &["procstatstate"],
    },
    Exception {
        call: both(202, 98),
        why: "futex: where the C library waits for a lock or for a thread, it then asks again and again",
        cases: &[
            "forkexecstorm",
            "mtforkcorrupt",
            "tlbibroadcast",
            "windowcoherence",
        ],
    },
    Exception {
        call: both(186, 178),
        why: "gettid: the standard library wants it for a lock, and is content with any number",
        cases: &[
            "forkexecstorm",
            "procladder_mt",
            "tlbibroadcast",
            "windowcoherence",
        ],
    },
    Exception {
        call: both(35, 101),
        why: "nanosleep, which only gives others the time to go wrong",
        cases: &["forksleepfork", "mtforkcorrupt", "procladder_mt"],
    },
    Exception {
        call: Number {
            x86_64: Some(34),
            aarch64: None,
        },
        why: "pause: the program then asks again and again until its signal comes",
        cases: &["procladder", "procladder_mt"],
    },
    Exception {
        call: both(219, 128),
        why: "restart_syscall: Linux makes it itself, after a signal in a sleep that nobody measures",
        cases: &["forksleepfork", "mtforkcorrupt"],
    },
    Exception {
        call: both(15, 139),
        why: "rt_sigreturn: a child of theirs has to end with a signal, and does so with another one",
        cases: &["forkprotectexec"],
    },
    Exception {
        call: both(24, 124),
        why: "sched_yield, which only lets others go first",
        cases: &["tlbibroadcast"],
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

const fn five_c(name: &'static str) -> Spec {
    in_archive(name, Archive("std-slice5c"))
}
const SLICE_5: Early = Early {
    slice: 5,
    programs: &[
        five_c("brkbeyondbreak"),
        five_c("childrusage"),
        five_c("childsubreaper"),
        five_c("cloneexitsig"),
        five_c("execvereset"),
        five_c("forkchildkernelcow"),
        five_c("forkexecstorm"),
        five_c("forkprotectexec"),
        five_c("forksleepfork"),
        five_c("maskfork"),
        five_c("mtforkcorrupt"),
        five_c("nativebrk"),
        five_c("nxwritableimage"),
        five_c("pidnswait"),
        five_c("procladder"),
        five_c("procladder_mt"),
        five_c("proclife"),
        five_c("procstatstate"),
        five_c("roprotect"),
        five_c("setpgidparentgroup"),
        five_c("timeschildren"),
        five_c("tlbibroadcast"),
        five_c("vforkpid"),
        five_c("windowcoherence"),
    ],
    cases: &[
        Case::plain("brkbeyondbreak"),
        Case::plain("childrusage"),
        Case::plain("childsubreaper"),
        Case::plain("cloneexitsig"),
        Case::plain("execvereset"),
        Case::plain("forkchildkernelcow"),
        Case::plain("forkexecstorm"),
        Case::plain("forkprotectexec"),
        Case::plain("forksleepfork"),
        Case::plain("maskfork"),
        Case::plain("mtforkcorrupt"),
        Case::plain("nativebrk"),
        Case::plain("nxwritableimage"),
        Case::plain("pidnswait"),
        Case::plain("procladder"),
        Case::plain("procladder_mt"),
        Case::plain("proclife"),
        Case::plain("procstatstate"),
        Case::plain("roprotect"),
        Case::plain("setpgidparentgroup"),
        Case::plain("timeschildren"),
        Case::plain("tlbibroadcast"),
        Case::plain("vforkpid"),
        Case::plain("windowcoherence"),
    ],
    not_ready: &[
        ("abortdeath", ANEW),
        ("alarmretval", ANEW),
        ("blockingpipewrite", LATER),
        ("bsd_signal_xlate", LATER),
        ("clone3exithandled", ANEW),
        ("clone3pidfdsig", ANEW),
        ("clone3signalflight", ANEW),
        ("cloneexithandled", ANEW),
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
        ("eventfdsignalmatrix", LATER),
        ("execsig", LATER),
        ("faultaddr", LATER),
        ("forksigwalk", ANEW),
        ("futexcheckpointexit", ANEW),
        ("futexforkrequeue", ANEW),
        ("futexforkwakegroups", ANEW),
        ("futexwaiterstates", ANEW),
        ("itimer", ANEW),
        ("itimerprofidle", LATER),
        ("killchld", ANEW),
        ("killfault", ANEW),
        ("killgroup", ANEW),
        ("killreap", LATER),
        ("killrt", LATER),
        ("killtarget", ANEW),
        ("mprotectexec", ANEW),
        ("mremapshrink", ANEW),
        ("mtsigrelease", LATER),
        ("nanosleeprem", LATER),
        ("pauseeintr", ANEW),
        ("pauseinterrupt2", ANEW),
        ("pendingunblock", LATER),
        ("pidnsinitsig", LATER),
        ("pipelargewrite", LATER),
        ("pollevent", LATER),
        ("ppollunblock", LATER),
        ("preemptsigstorm", LATER),
        ("procselfstatleader", ANEW),
        ("procsignalmask", LATER),
        ("procsignalmulti", LATER),
        ("procstat", ANEW),
        ("ringclockchild", LATER),
        ("rtsigqueueinfo", ANEW),
        ("rtsigqueueinfoxthread", ANEW),
        ("rtsigtimedwaitsiginfo", LATER),
        ("saresethand", LATER),
        ("selectnfds", ANEW),
        ("selecttimeout", ANEW),
        ("selfraise", LATER),
        ("shmnestedfork", ANEW),
        ("sigactionresetinfo", ANEW),
        ("sigbadstack", ANEW),
        ("sigchld", LATER),
        ("siginfo", LATER),
        ("signalexit", LATER),
        ("signalfd4", ANEW),
        ("signalfdread", LATER),
        ("signals", LATER),
        ("sigpairrace", LATER),
        ("sigpipewrite", ANEW),
        ("sigqueueusr1", LATER),
        ("sigreenter", LATER),
        ("sigstopjobcontrol", LATER),
        ("sigsuspendxthread", LATER),
        ("sigtimedwaitintr", ANEW),
        ("sigunblockpending", LATER),
        ("sigwaitalarm", LATER),
        ("sigwaitblock", ANEW),
        ("sigwaitmatrix", LATER),
        ("sigwaitthread", LATER),
        ("tgsigqueue", ANEW),
        ("threadstatstate", ANEW),
        ("timeclock", LATER),
        ("waitidspec", ANEW),
        ("waitrestart", ANEW),
        ("waitsiblingsigchld", ANEW),
        ("xprocsigign", LATER),
        ("xsignal", ANEW),
        ("xthreadsig", LATER),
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
