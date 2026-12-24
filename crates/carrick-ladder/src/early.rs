//! Programs of slices that haven't begun. **None of them is known to pass, and nothing here runs them on carrick.** All
//! that we have is what real Linux says to each, so that a slice finds its yardstick ready.
//!
//! When a slice begins, its programs move to `programs::SLICE_N`, the list of what must pass. Their records then move
//! from `native/recorded-only` to the others. What is [`Early::later`] stays only recorded.
//!
//! `tests/native/early.rs` runs each once on real Linux in every run of the tests, and compares. It does more only for a
//! new record, because that takes minutes: Linux is asked 20 times, and once without each call that the program makes. A
//! record says which program and which runner it was taken with. If either has changed, the test prints a new one and fails.

use crate::images::Official;
use crate::programs::{Archive, Case, MANUALS, Spec, TargetArch, in_archive, linux, slice_2};
use carrick_wire::wrong;
use std::collections::BTreeSet;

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
    /// The cases that ask for something that this slice doesn't bring, each with the reason. Its programs can pass without them, and then
    /// this slice isn't early any more.
    pub later: &'static [(&'static str, &'static str)],
}

/// Each slice that has records, and hasn't begun. Once the last one has, this file and its tests go too.
pub const SLICES: &[Early] = &[
    SLICE_3,
    SLICE_3_FILES,
    SLICE_3_DEBIAN,
    SLICE_3_ALPINE,
    SLICE_4,
    SLICE_5,
];

/// The cases to which Linux says something else on arm64 than on x86-64.
pub const CPUS_DIFFER: &[&str] = &[
    // One program begins at an address that isn't a multiple of 4. arm64 has no instruction there, and says SIGBUS. For x86-64 any address
    // will do, but nobody may run what is in this one: SIGSEGV.
    "scripts-programs",
    // An image has other programs for each CPU.
    "debian-lists",
    "alpine-lists",
    // They ask for calls that only x86-64 has.
    "epoll-old",
    "getitimer-alarm",
    // Linux tells what the CPU has found wrong, and each CPU has its own way to say that. On arm64 a division by 0 is no mistake.
    "rt_sigaction-traps",
    // As the first two.
    "rt_sigsuspend-pause",
    "select-old",
];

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
            .filter(move |case| case.ours().is_none_or(|spec| spec.is_for(arch)))
            .chain(must_pass)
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
    image: Image::Small,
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
    later: &[
        (
            "advice-children",
            "asks for `DONTFORK` and `WIPEONFORK`, which carrick gets once a program needs them",
        ),
        ("advice-rare", "calls `mlock`, and no slice has that yet"),
    ],
};

/// One part of a program: its argument.
const fn part(name: &'static str, program: &'static str, args: &'static [&'static str]) -> Case {
    Case {
        name,
        args,
        ..Case::plain(program)
    }
}
/// Slice 3's programs that ask about files, links and scripts.
const SLICE_3_FILES: Early = Early {
    slice: 3,
    image: Image::Yardstick,
    programs: &[
        linux("escape"),
        linux("first_file"),
        linux("lists"),
        linux("mapfile"),
        linux("paths"),
        linux("readfile"),
        linux("readonly"),
        linux("reads_input"),
        linux("scripts"),
        linux("starts"),
        linux("whatfiles"),
    ],
    cases: &[
        Case::plain("escape"),
        Case::plain("first_file"),
        part("lists-ours", "lists", &["ours"]),
        Case::plain("mapfile"),
        Case::plain("paths"),
        // Every path of up to four parts from nine names.
        part("paths-all", "paths", &["all"]),
        part("paths-older", "paths", &["older"]),
        Case::plain("readfile"),
        Case::plain("readonly"),
        part("readonly-access", "readonly", &["access"]),
        part("readonly-running", "readonly", &["running"]),
        Case {
            wants_letters: true,
            ..Case::plain("reads_input")
        },
        Case::plain("scripts"),
        part("scripts-programs", "scripts", &["programs"]),
        part("starts-few", "starts", &["20", "/nothing"]),
        // For timing: about 2 s in Docker.
        part("starts", "starts", &["4000", "/nothing"]),
        Case::plain("whatfiles"),
        part("whatfiles-lists", "whatfiles", &["lists"]),
        part("whatfiles-others", "whatfiles", &["others"]),
    ],
    not_ready: &[],
    later: &[],
};

/// A line for an image's own shell. It finds what Docker gives to a container's first program.
const fn shell(name: &'static str, line: &'static [&'static str; 2]) -> Case {
    Case {
        name,
        is_ours: false,
        args: line,
        env: &[
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "HOSTNAME=carrick",
            "HOME=/root",
        ],
        ..Case::plain("bin/sh")
    }
}
const fn somebodys(name: &'static str, path: &'static str) -> Case {
    Case {
        name,
        is_ours: false,
        ..Case::plain(path)
    }
}
/// What slice 3 has to show at its end.
const DEMONSTRATION: &[&str; 2] = &["-c", "seq 1000 | sort -rn | head -3"];
/// These need a handler for a signal. So they wait until there is one.
const WAITS_BEHIND: &[&str; 2] = &["-c", "seq 3 & wait"];
const TRAPS: &[&str; 2] = &["-c", "trap 'echo hi' INT; kill -INT $$"];
const HANDLERS: &str = "needs handlers, and even their thin version is a piece of its own";
const SLICE_3_DEBIAN: Early = Early {
    slice: 3,
    image: Image::Official(Official::Debian),
    programs: &[],
    cases: &[
        // The first program of a distribution that runs, and the first with somebody else's loader.
        somebodys("debian-true", "bin/true"),
        shell("debian-demonstration", DEMONSTRATION),
        shell("debian-waits_behind", WAITS_BEHIND),
        shell("debian-traps", TRAPS),
        part("debian-lists", "lists", &[]),
    ],
    not_ready: &[],
    later: &[
        ("debian-waits_behind", HANDLERS),
        ("debian-traps", HANDLERS),
    ],
};
const SLICE_3_ALPINE: Early = Early {
    slice: 3,
    image: Image::Official(Official::Alpine),
    programs: &[],
    cases: &[
        somebodys("alpine-true", "bin/true"),
        shell("alpine-demonstration", DEMONSTRATION),
        shell("alpine-waits_behind", WAITS_BEHIND),
        shell("alpine-traps", TRAPS),
        part("alpine-lists", "lists", &[]),
    ],
    not_ready: &[],
    later: &[
        ("alpine-waits_behind", HANDLERS),
        ("alpine-traps", HANDLERS),
    ],
};

const fn four(name: &'static str) -> Spec {
    in_archive(name, Archive("std-slice4"))
}
/// `docs/design/core.md`, "I'd refuse to add before the first proof".
const LOCKS_WITH_AN_OWNER: &str =
    "asks for a `futex` with priority inheritance, and `core.md` has none before the first proof";
const SLICE_4: Early = Early {
    slice: 4,
    image: Image::Small,
    programs: &[
        four("altstacktid"),
        four("clockgetres"),
        linux("clock_nanosleep"),
        linux("clone"),
        linux("clone3"),
        four("clonefsumask"),
        four("execpipe"),
        four("exitgroupmainthreads"),
        four("exitgroupthreads"),
        four("forkcowwaitoutput"),
        four("forkexecpthread"),
        four("forkfpreclaim"),
        four("forkstackstorm"),
        linux("futex"),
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
        linux("rt_sigprocmask"),
        linux("wait4"),
    ],
    cases: &[
        Case::plain("altstacktid"),
        Case::plain("clockgetres"),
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
        Case::plain("clonefsumask"),
        Case::plain("execpipe"),
        Case::plain("exitgroupmainthreads"),
        Case::plain("exitgroupthreads"),
        Case::plain("forkcowwaitoutput"),
        Case::plain("forkexecpthread"),
        Case::plain("forkfpreclaim"),
        Case::plain("forkstackstorm"),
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
            name: "futex-pi-processes",
            args: &["pi-processes"],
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
        // Written anew from the manual pages.
        Case {
            name: "rt_sigprocmask-threads",
            args: &["threads"],
            ..Case::plain("rt_sigprocmask")
        },
        // Together with `getrusage`.
        Case {
            name: "wait4-usage",
            args: &["usage"],
            ..Case::plain("wait4")
        },
    ],
    not_ready: &[],
    later: &[
        ("futex-pi", LOCKS_WITH_AN_OWNER),
        ("futex-pi-mistakes", LOCKS_WITH_AN_OWNER),
        ("futex-pi-processes", LOCKS_WITH_AN_OWNER),
    ],
};
const SLICE_5: Early = Early {
    slice: 5,
    image: Image::Small,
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
            name: "futex-pi-signals",
            args: &["pi-signals"],
            ..Case::plain("futex")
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
    later: &[("futex-pi-signals", LOCKS_WITH_AN_OWNER)],
};

/// The files of [`Image::Small`], beside the programs themselves. Docker also mounts `/dev`, `/proc` and `/sys`, in both images. Nobody
/// can change any of it.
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
