//! Programs of slices that aren't done. **Only those in [`RUN_ALREADY`] are known to pass.** Of the others we have what real Linux says to
//! each, so that a slice finds its yardstick ready. `tests/slice3.rs` runs those of slice 3 on carrick, and wants that they still differ.
//!
//! When a slice begins, its programs move to `programs::SLICE_N`, the list of what must pass. Their records then move
//! from `native/recorded-only` to the others. What is [`Early::later`] stays only recorded,
//! and moves to the entry of the next slice. A case that has waited for that one is then one of its own, and the others stay in
//! its `later`. Their program is on both lists then, so `what_must_pass_isnt_only_recorded` has to compare cases from there on.
//!
//! `tests/native/early.rs` runs each once on real Linux in every run of the tests, and compares. It does more only for a
//! new record, because that takes minutes: Linux is asked 20 times, and once without each call that the program makes. A
//! record says which program and which runner it was taken with. If either has changed, the test prints a new one and fails.

use crate::images::Official;
use crate::programs::{Archive, Case, MANUALS, Spec, TargetArch, in_archive, linux, slice_2};
use carrick_wire::wrong;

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

/// Each slice that has records, and hasn't begun. Once the last one has, this file and its tests go too.
pub const SLICES: &[Early] = &[
    SLICE_3,
    SLICE_3_FILES,
    SLICE_3_DEBIAN,
    SLICE_3_ALPINE,
    SLICE_4,
    SLICE_5,
];

/// The slices whose cases all run on carrick, whatever comes of it: `tests/slice3.rs`. It says itself when one does what Linux does. For
/// the others, `a_slice_whose_calls_are_here_isnt_early` can only go by the calls that they make.
pub const TRIED: &[u8] = &[3];
/// The cases that carrick runs as Linux does, though the rest of their slice isn't there yet. `tests/slice3.rs` runs each
/// of them in its image, and holds it to that. Of all others it wants that they still miss a call.
pub const RUN_ALREADY: &[&str] = &[
    "accessx",
    "closedstdio",
    "devnullseek",
    "etchostnamefile",
    "execfatalstatus",
    "execvenonutf8",
    "forkserial",
    "forkserial-dirty",
    "mapfixed",
    "mapfixedfork",
    "mapflags",
    "mapflags-file",
    "mmap",
    "mmap-limits",
    "mmap-descriptors",
    "mprotect-file",
    "newfstatat",
    "openempty",
    "recursionguard",
    "rlimitnofile",
    "rosharedbus",
    "selfhostnameresolve",
    "sigaltstack-exec",
    "escape",
    "fchdir",
    "first_file",
    "lists-ours",
    "mapfile",
    "paths",
    "paths-all",
    "paths-older",
    "readfile",
    "readonly",
    "readonly-access",
    "scripts",
    "scripts-programs",
    "starts-few",
    "starts",
    "whatfiles",
    "whatfiles-lists",
    "whatfiles-others",
    "debian-true",
    "debian-echo",
    "debian-seq",
    "debian-cat",
    "debian-head",
    "debian-wc",
    "debian-uname",
    "debian-printenv",
    "debian-ls",
    "debian-sort",
    "debian-uniq",
    "debian-sed",
    "debian-grep",
    "debian-which",
    "debian-perl",
    "debian-sh",
    "debian-bash",
    "debian-lists",
    "alpine-true",
    "alpine-demonstration",
    "alpine-lists",
    "advice",
    "advice-stays",
    "hugepage",
    "mmaptrimprotect",
    "mmapv8align",
    "mremap",
    "mremapgrow",
    "remaps-shared",
    "rlimitasdata",
];

/// The cases to which Linux says something else on arm64 than on x86-64.
pub const CPUS_DIFFER: &[&str] = &[
    // It asks for calls that only x86-64 has.
    "clocks-older",
    // One program begins at an address that isn't a multiple of 4. arm64 has no instruction there, and says SIGBUS. For x86-64 any address
    // will do, but nobody may run what is in this one: SIGSEGV.
    "scripts-programs",
    // An image has other programs for each CPU.
    "debian-lists",
    "alpine-lists",
    // As the first one.
    "epoll-old",
    "getitimer-alarm",
    // Linux tells what the CPU has found wrong, and each CPU has its own way to say that. On arm64 a division by 0 is no mistake.
    "rt_sigaction-traps",
    // As the first one.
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
    image: Image::Small,
    programs: &[
        three("accessx"),
        linux("advice"),
        linux("clocks"),
        three("closedstdio"),
        three("devnullseek"),
        three("etchostnamefile"),
        three("execfatalstatus"),
        three("execvenonutf8"),
        linux("fchdir"),
        three("forkserial"),
        linux("forks_like_glibc"),
        three("hugepage"),
        three("mapfixed"),
        three("mapfixedfork"),
        linux("mapflags"),
        three("mmaptrimprotect"),
        linux("mmap"),
        three("mmapv8align"),
        linux("mprotect"),
        linux("mremap"),
        three("mremapgrow"),
        linux("newfstatat"),
        three("openempty"),
        linux("prctl"),
        linux("prlimit64"),
        three("recursionguard"),
        linux("remaps"),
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
            name: "advice-cuts",
            args: &["cuts"],
            ..Case::plain("advice")
        },
        Case {
            name: "advice-data",
            args: &["data"],
            ..Case::plain("advice")
        },
        Case {
            name: "advice-rare",
            args: &["rare"],
            ..Case::plain("advice")
        },
        Case {
            name: "advice-stays",
            args: &["stays"],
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
        Case::plain("fchdir"),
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
        Case::plain("mapflags"),
        Case {
            name: "mapflags-file",
            args: &["file"],
            ..Case::plain("mapflags")
        },
        Case::plain("mmaptrimprotect"),
        Case::plain("mmap"),
        Case {
            name: "mmap-limits",
            args: &["limits"],
            ..Case::plain("mmap")
        },
        Case {
            name: "mmap-descriptors",
            args: &["descriptors"],
            ..Case::plain("mmap")
        },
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
        Case {
            name: "prlimit64-memory-more",
            args: &["memory-more"],
            ..Case::plain("prlimit64")
        },
        Case::plain("recursionguard"),
        Case {
            name: "remaps-shared",
            args: &["shared"],
            ..Case::plain("remaps")
        },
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
        Later {
            case: "advice-children",
            until: Until::AProgramNeedsIt,
            why: "it asks for `WIPEONFORK`",
        },
        Later {
            case: "advice-cuts",
            until: Until::AProgramNeedsIt,
            why: "advice that does nothing here doesn't cut a mapping either",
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
        Later {
            case: "mprotect-kinds",
            until: Until::AProgramNeedsIt,
            why: "it maps memory with `MAP_GROWSDOWN`. We know of no program that does",
        },
        // Slice 3 writes the name, the core file and no new privileges, and refuses the rest. So a program goes on as on an older Linux.
        // The census is `docs/design/census2.txt`: what programs asked of real Linux while Debian's packages came and went.
        Later {
            case: "prctl",
            until: Until::AProgramNeedsIt,
            why: "it asks for the timers' slack, how time is measured, and `PR_SET_KEEPCAPS`. The census has the last of these, 4 times",
        },
        Later {
            case: "prctl-capabilities",
            until: Until::AProgramNeedsIt,
            why: "it asks which capabilities there are, and for the securebits. The census has both, 611 and 59 times",
        },
        Later {
            case: "prctl-family",
            until: Until::AProgramNeedsIt,
            why: "it asks for a signal when its parent dies, and to get orphans. The census has the signal, 4 times",
        },
        Later {
            case: "prctl-memory",
            until: Until::AProgramNeedsIt,
            why: "it asks for `PR_SET_MDWE` and `PR_SET_THP_DISABLE`. The census has neither",
        },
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
    later: &[Later {
        case: "readonly-running",
        until: Until::Slice(6),
        why: "somebody runs that program, and Linux says ETXTBSY. Carrick says EROFS on purpose, until files can be written",
    }],
};

/// What Docker gives to a container's first program.
const FROM_DOCKER: &[&str] = &[
    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "HOSTNAME=carrick",
    "HOME=/root",
];
/// A program of the image, with these arguments.
const fn theirs(name: &'static str, path: &'static str, args: &'static [&'static str]) -> Case {
    Case {
        name,
        is_ours: false,
        args,
        env: FROM_DOCKER,
        ..Case::plain(path)
    }
}
/// A line for an image's own shell.
const fn shell(name: &'static str, line: &'static [&'static str; 2]) -> Case {
    theirs(name, "bin/sh", line)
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
/// One program after another, and the shell goes on when each has ended. Both shells ask for `vfork` for that, and for `fork` in a
/// pipeline.
const ONE_BY_ONE: &[&str; 2] = &["-c", "expr 6 \\* 7; expr 1 - 1 > /dev/null; echo $?"];
/// These need a handler for a signal.
const WAITS_BEHIND: &[&str; 2] = &["-c", "seq 3 & wait"];
const TRAPS: &[&str; 2] = &["-c", "trap 'echo hi' INT; kill -INT $$"];
/// Slice 5 brings handlers. Their thin version may land before it: then these have to pass with it, and whoever builds it moves them.
/// `rt_sigaction` is here already and runs no handler, so to wait for the calls alone would be too short.
const fn with_a_handler(case: &'static str) -> Later {
    Later {
        case,
        until: Until::Slice(5),
        why: "needs a signal's handler",
    }
}
const SLICE_3_DEBIAN: Early = Early {
    slice: 3,
    image: Image::Official(Official::Debian),
    programs: &[],
    cases: &[
        // The first program of a distribution that runs, and the first with somebody else's loader.
        somebodys("debian-true", "bin/true"),
        theirs("debian-echo", "bin/echo", &["hello", "there"]),
        theirs("debian-seq", "usr/bin/seq", &["3"]),
        theirs("debian-cat", "bin/cat", &["/etc/debian_version"]),
        theirs("debian-head", "usr/bin/head", &["-n", "2", "/etc/passwd"]),
        theirs("debian-wc", "usr/bin/wc", &["-l", "/etc/passwd"]),
        // Its name and the machine's. The rest of `uname -a` says which Linux it is.
        theirs("debian-uname", "bin/uname", &["-sn"]),
        // Not `env`: that ends with 125 if it can't write, and so does Docker.
        theirs("debian-printenv", "usr/bin/printenv", &[]),
        theirs("debian-ls", "bin/ls", &["/usr"]),
        theirs("debian-sort", "usr/bin/sort", &["-r", "/etc/shells"]),
        theirs("debian-uniq", "usr/bin/uniq", &["-c", "/etc/shells"]),
        theirs(
            "debian-sed",
            "usr/bin/sed",
            &["-n", "s/root/nobody/p", "/etc/passwd"],
        ),
        // It prints nothing if its output is `/dev/null`, and that is where the runner sends it to hear its calls. So here it never does.
        theirs(
            "debian-grep",
            "usr/bin/grep",
            &["-q", "nologin", "/etc/passwd"],
        ),
        theirs("debian-id", "usr/bin/id", &[]),
        // A script of Debian's own.
        theirs("debian-which", "usr/bin/which.debianutils", &["ls"]),
        theirs(
            "debian-perl",
            "usr/bin/perl",
            &["-e", "print 6 * 7, \"\\n\""],
        ),
        // It wants to know what time it is before it looks for anything, and ends itself if nobody says so. On x86-64 it asks `time`,
        // because carrick has no vDSO.
        theirs(
            "debian-find",
            "usr/bin/find",
            &["/etc", "-maxdepth", "1", "-name", "passwd"],
        ),
        // It goes back to where it was with `fchdir` before it starts somebody. Without that it prints a mistake and finds nothing.
        theirs(
            "debian-find_exec",
            "usr/bin/find",
            &[
                "/usr/share/doc/base-files",
                "-name",
                "copyright",
                "-exec",
                "wc",
                "-l",
                "{}",
                ";",
            ],
        ),
        // Two shells that start nobody else.
        shell("debian-sh", &["-c", "echo from dash; exit 3"]),
        theirs("debian-bash", "bin/bash", &["-c", "echo $((6 * 7))"]),
        shell("debian-one_by_one", ONE_BY_ONE),
        shell("debian-demonstration", DEMONSTRATION),
        shell("debian-waits_behind", WAITS_BEHIND),
        shell("debian-traps", TRAPS),
        part("debian-lists", "lists", &[]),
    ],
    not_ready: &[],
    later: &[
        with_a_handler("debian-waits_behind"),
        with_a_handler("debian-traps"),
    ],
};
const SLICE_3_ALPINE: Early = Early {
    slice: 3,
    image: Image::Official(Official::Alpine),
    programs: &[],
    cases: &[
        somebodys("alpine-true", "bin/true"),
        shell("alpine-one_by_one", ONE_BY_ONE),
        shell("alpine-demonstration", DEMONSTRATION),
        shell("alpine-waits_behind", WAITS_BEHIND),
        shell("alpine-traps", TRAPS),
        part("alpine-lists", "lists", &[]),
    ],
    not_ready: &[],
    later: &[
        with_a_handler("alpine-waits_behind"),
        with_a_handler("alpine-traps"),
    ],
};

const fn four(name: &'static str) -> Spec {
    in_archive(name, Archive("std-slice4"))
}
/// `docs/design/core.md`, "I'd refuse to add before the first proof".
const LOCKS_WITH_AN_OWNER: &str =
    "asks for a `futex` with priority inheritance, and `core.md` has none before the first proof";
const fn with_an_owner(case: &'static str) -> Later {
    Later {
        case,
        until: Until::AProgramNeedsIt,
        why: LOCKS_WITH_AN_OWNER,
    }
}
/// This slice also counts how much CPU time a process has used. Then `prlimit64` has to hold a limit on that. Until then such a limit
/// is refused if somebody could reach it, so `prlimit64-each` sets one that nobody can. Ask real Linux about one that is reached.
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
        with_an_owner("futex-pi"),
        with_an_owner("futex-pi-mistakes"),
        with_an_owner("futex-pi-processes"),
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
    later: &[with_an_owner("futex-pi-signals")],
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
