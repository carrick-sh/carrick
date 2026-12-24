//! Programs of slices that haven't begun. **None of them is known to pass, and nothing here runs them on carrick.** All
//! that we have is what real Linux says to each, so that a slice finds its yardstick ready.
//!
//! When a slice begins, its programs move to `programs::SLICE_N`, the list of what must pass. Their records then move
//! from `native/recorded-only` to the others.
//!
//! `tests/native/early.rs` runs each once on real Linux in every run of the tests, and compares. It does more only for a
//! new record, because that takes minutes: Linux is asked 20 times, and once without each call that the program makes. A
//! record says which program and which runner it was taken with. If either has changed, the test prints a new one and fails.

use crate::programs::{Archive, Case, MANUALS, Spec, TargetArch, in_archive, linux, slice_2};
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
pub const SLICES: &[Early] = &[SLICE_3, SLICE_4, SLICE_5];

/// The cases to which Linux says something else on arm64 than on x86-64. Four ask for calls that only x86-64 has. In
/// `rt_sigaction-traps` Linux tells what the CPU has found wrong, and each CPU has its own way to say that. On arm64 a division by 0
/// is no mistake.
pub const CPUS_DIFFER: &[&str] = &[
    "epoll-old",
    "getitimer-alarm",
    "rt_sigaction-traps",
    "rt_sigsuspend-pause",
    "select-old",
];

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
];
/// Whether this case may print its record on a Linux without this call.
pub fn needs_no_notice(case: &str, call: u32, arch: TargetArch) -> bool {
    let its = |cases: &[&str]| cases.is_empty() || cases.contains(&case);
    let mut exceptions = NEEDNT_BE_NOTICED.iter();
    exceptions.any(|one| one.call.on(arch) == Some(call) && its(one.cases))
        || wrong!(NobodyNeedsItsCalls)
}

/// Every program that is only recorded, once. One that also has a case that must pass is in `programs::MANUALS`.
pub fn all() -> impl Iterator<Item = &'static Spec> {
    SLICES.iter().enumerate().flat_map(|(at, early)| {
        let before = SLICES[..at].iter().flat_map(|early| early.programs);
        let others: Vec<_> = before.chain(MANUALS).map(|spec| spec.name).collect();
        early
            .programs
            .iter()
            .filter(move |spec| !others.contains(&spec.name))
    })
}
impl Early {
    /// All its cases on this CPU.
    pub fn cases(&self, arch: TargetArch) -> impl Iterator<Item = &'static Case> {
        let forgotten = |case: &Case| wrong!(EarlyListForgetsOne) && case.name == "openempty";
        let cases = self.cases.iter().filter(move |case| !forgotten(case));
        let must_pass = slice_2(arch).take(usize::from(wrong!(ACaseIsOnBothLists)));
        cases
            .filter(move |case| case.spec().is_for(arch))
            .chain(must_pass)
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
        linux("mprotect"),
        linux("mremap"),
        three("mremapgrow"),
        linux("newfstatat"),
        three("openempty"),
        linux("prctl"),
        three("recursionguard"),
        three("rlimitasdata"),
        three("rlimitnofile"),
        three("rosharedbus"),
        three("selfhostnameresolve"),
        linux("sigaltstack"),
        linux("sysinfo"),
    ],
    cases: &[
        Case::plain("accessx"),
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
        Case {
            name: "mprotect-file",
            args: &["file"],
            ..Case::plain("mprotect")
        },
        Case {
            name: "mprotect-kinds",
            args: &["kinds"],
            ..Case::plain("mprotect")
        },
        Case::plain("mremap"),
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
        Case {
            name: "sigaltstack-exec",
            args: &["exec"],
            ..Case::plain("sigaltstack")
        },
        Case::plain("sysinfo"),
    ],
    not_ready: &[],
};
const SLICE_4: Early = Early {
    slice: 4,
    programs: &[
        linux("clock_nanosleep"),
        linux("clone"),
        linux("clone3"),
        linux("futex"),
        linux("rt_sigprocmask"),
    ],
    cases: &[
        Case::plain("clock_nanosleep"),
        Case {
            name: "clock_nanosleep-threads",
            args: &["threads"],
            ..Case::plain("clock_nanosleep")
        },
        Case::plain("clone"),
        Case {
            name: "clone-parent",
            args: &["parent"],
            ..Case::plain("clone")
        },
        Case {
            name: "clone-shares",
            args: &["shares"],
            ..Case::plain("clone")
        },
        Case {
            name: "clone-threads",
            args: &["threads"],
            ..Case::plain("clone")
        },
        Case {
            name: "clone-vfork",
            args: &["vfork"],
            ..Case::plain("clone")
        },
        Case::plain("clone3"),
        Case::plain("futex"),
        Case {
            name: "futex-pi",
            args: &["pi"],
            ..Case::plain("futex")
        },
        Case {
            name: "futex-pi-mistakes",
            args: &["pi-mistakes"],
            ..Case::plain("futex")
        },
        Case {
            name: "futex-processes",
            args: &["processes"],
            ..Case::plain("futex")
        },
        Case {
            name: "futex-robust",
            args: &["robust"],
            ..Case::plain("futex")
        },
        Case {
            name: "futex-threads",
            args: &["threads"],
            ..Case::plain("futex")
        },
        Case {
            name: "rt_sigprocmask-threads",
            args: &["threads"],
            ..Case::plain("rt_sigprocmask")
        },
    ],
    not_ready: &[],
};
const SLICE_5: Early = Early {
    slice: 5,
    programs: &[
        linux("clock_nanosleep"),
        linux("clone"),
        linux("epoll"),
        linux("futex"),
        linux("getitimer"),
        linux("kill"),
        linux("rt_sigaction"),
        linux("rt_sigprocmask"),
        linux("rt_sigqueueinfo"),
        linux("rt_sigsuspend"),
        linux("rt_sigtimedwait"),
        linux("select"),
        linux("sigaltstack"),
        linux("signalfd4"),
        linux("tkill"),
        linux("wait4"),
    ],
    cases: &[
        Case {
            name: "clock_nanosleep-signals",
            args: &["signals"],
            ..Case::plain("clock_nanosleep")
        },
        Case {
            name: "clone-pidfd",
            args: &["pidfd"],
            ..Case::plain("clone")
        },
        Case {
            name: "clone-signals",
            args: &["signals"],
            ..Case::plain("clone")
        },
        Case::plain("epoll"),
        Case {
            name: "epoll-old",
            args: &["old"],
            ..Case::plain("epoll")
        },
        Case {
            name: "epoll-signals",
            args: &["signals"],
            ..Case::plain("epoll")
        },
        Case {
            name: "epoll-wait",
            args: &["wait"],
            ..Case::plain("epoll")
        },
        Case {
            name: "futex-signals",
            args: &["signals"],
            ..Case::plain("futex")
        },
        Case::plain("getitimer"),
        Case {
            name: "getitimer-alarm",
            args: &["alarm"],
            ..Case::plain("getitimer")
        },
        Case {
            name: "getitimer-ends",
            args: &["ends"],
            ..Case::plain("getitimer")
        },
        Case {
            name: "getitimer-exec",
            args: &["exec"],
            ..Case::plain("getitimer")
        },
        Case {
            name: "kill-default",
            args: &["default"],
            ..Case::plain("kill")
        },
        Case {
            name: "kill-groups",
            args: &["groups"],
            ..Case::plain("kill")
        },
        Case {
            name: "kill-stopped",
            args: &["stopped"],
            ..Case::plain("kill")
        },
        Case {
            name: "rt_sigaction-children",
            args: &["children"],
            ..Case::plain("rt_sigaction")
        },
        Case {
            name: "rt_sigaction-exec",
            args: &["exec"],
            ..Case::plain("rt_sigaction")
        },
        Case {
            name: "rt_sigaction-fault",
            args: &["fault"],
            ..Case::plain("rt_sigaction")
        },
        Case {
            name: "rt_sigaction-handler",
            args: &["handler"],
            ..Case::plain("rt_sigaction")
        },
        Case {
            name: "rt_sigaction-traps",
            args: &["traps"],
            ..Case::plain("rt_sigaction")
        },
        Case {
            name: "rt_sigprocmask-fork",
            args: &["fork"],
            ..Case::plain("rt_sigprocmask")
        },
        Case {
            name: "rt_sigprocmask-waits",
            args: &["waits"],
            ..Case::plain("rt_sigprocmask")
        },
        Case::plain("rt_sigqueueinfo"),
        Case {
            name: "rt_sigqueueinfo-queue",
            args: &["queue"],
            ..Case::plain("rt_sigqueueinfo")
        },
        Case::plain("rt_sigsuspend"),
        Case {
            name: "rt_sigsuspend-pause",
            args: &["pause"],
            ..Case::plain("rt_sigsuspend")
        },
        Case {
            name: "rt_sigsuspend-sleeps",
            args: &["sleeps"],
            ..Case::plain("rt_sigsuspend")
        },
        Case::plain("rt_sigtimedwait"),
        Case {
            name: "rt_sigtimedwait-sleeps",
            args: &["sleeps"],
            ..Case::plain("rt_sigtimedwait")
        },
        Case::plain("select"),
        Case {
            name: "select-old",
            args: &["old"],
            ..Case::plain("select")
        },
        Case {
            name: "select-signals",
            args: &["signals"],
            ..Case::plain("select")
        },
        Case {
            name: "sigaltstack-handler",
            args: &["handler"],
            ..Case::plain("sigaltstack")
        },
        Case::plain("signalfd4"),
        Case {
            name: "signalfd4-others",
            args: &["others"],
            ..Case::plain("signalfd4")
        },
        Case {
            name: "signalfd4-read",
            args: &["read"],
            ..Case::plain("signalfd4")
        },
        Case::plain("tkill"),
        Case {
            name: "tkill-threads",
            args: &["threads"],
            ..Case::plain("tkill")
        },
        Case {
            name: "wait4-signals",
            args: &["signals"],
            ..Case::plain("wait4")
        },
    ],
    not_ready: &[],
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
