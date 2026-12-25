//! Programs of slices that aren't done. **Only those in [`RUN_ALREADY`] are known to pass, and nothing runs the others on
//! carrick.** All that we have of those is what real Linux says to each, so that a slice finds its yardstick ready.
//!
//! When a slice begins, its programs move to `programs::SLICE_N`, the list of what must pass. Their records then move
//! from `native/recorded-only` to the others. What is [`Early::later`] stays only recorded,
//! and moves to the entry of the next slice. A case that has waited for that one is then one of its own, and the others stay in
//! its `later`. Their program is on both lists then, so `what_must_pass_isnt_only_recorded` has to compare cases from there on.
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
pub const SLICES: &[Early] = &[SLICE_3, SLICE_4, SLICE_5];

/// The cases that carrick runs as Linux does, though the rest of their slice isn't there yet. `cases_that_run_already` in
/// `tests/children.rs` holds it to that. They have no image, so a case that opens a file can't be here.
pub const RUN_ALREADY: &[&str] = &[
    "advice",
    "advice-stays",
    "hugepage",
    "mapfixed",
    "mapfixedfork",
    "mmap",
    "mmap-limits",
    "mmaptrimprotect",
    "mmapv8align",
    "mremap",
    "mremapgrow",
    "recursionguard",
    "remaps-shared",
    "rlimitasdata",
];

/// The cases to which Linux says something else on arm64 than on x86-64.
///
/// - Seven ask for calls that only x86-64 has.
/// - `mprotect_exec` says where an instruction is, and those of the two CPUs aren't equally long.
/// - In `rt_sigaction-traps` Linux tells what the CPU has found wrong, and each CPU has its own way to say that. On arm64 a division
///   by 0 is no mistake.
/// - In `sigframe`, `rt_sigreturn` finds nothing, and then SIGSEGV has another code on each.
/// - In `sigframe-restorer` a handler without `SA_RESTORER` ends the program on x86-64. On arm64 the kernel has a place that it can
///   return to.
pub const CPUS_DIFFER: &[&str] = &[
    "clocks-older",
    "clone-old",
    "clone-old-signals",
    "context-rights",
    "epoll-old",
    "eventfd2-old",
    "getitimer-alarm",
    "mprotect_exec",
    "poll-old-waits",
    "rt_sigaction-traps",
    "rt_sigsuspend-pause",
    "select-old",
    "sigframe",
    "sigframe-restorer",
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
        Case {
            name: "clocks-cpu-time",
            args: &["cpu-time"],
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
        linux("getrusage"),
        linux("nanosleep"),
        linux("rt_sigprocmask"),
        linux("sched_setaffinity"),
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
            name: "clone-old",
            args: &["old"],
            ..Case::plain("clone")
        },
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
        Case::plain("getrusage"),
        Case {
            name: "getrusage-children",
            args: &["children"],
            ..Case::plain("getrusage")
        },
        Case {
            name: "getrusage-exec",
            args: &["exec"],
            ..Case::plain("getrusage")
        },
        Case {
            name: "getrusage-threads",
            args: &["threads"],
            ..Case::plain("getrusage")
        },
        Case {
            name: "getrusage-times",
            args: &["times"],
            ..Case::plain("getrusage")
        },
        Case::plain("nanosleep"),
        Case {
            name: "rt_sigprocmask-threads",
            args: &["threads"],
            ..Case::plain("rt_sigprocmask")
        },
        Case::plain("sched_setaffinity"),
        Case {
            name: "sched_setaffinity-exec",
            args: &["exec"],
            ..Case::plain("sched_setaffinity")
        },
        Case {
            name: "sched_setaffinity-others",
            args: &["others"],
            ..Case::plain("sched_setaffinity")
        },
        Case {
            name: "sched_setaffinity-threads",
            args: &["threads"],
            ..Case::plain("sched_setaffinity")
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
    programs: &[
        linux("abort"),
        linux("clock_nanosleep"),
        linux("clone"),
        linux("context"),
        linux("cpu_limit"),
        linux("epoll"),
        linux("epoll_sets"),
        linux("eventfd2"),
        linux("fork_signals"),
        linux("futex"),
        linux("getitimer"),
        linux("kill"),
<<<<<<< HEAD
        linux("kill_everyone"),
        linux("mprotect_exec"),
        linux("orphaned_group"),
        linux("pidfd_open"),
        linux("poll"),
=======
        linux("nanosleep"),
>>>>>>> 3b0bb4fec58dcfa08b23c83cbc3d9c3f9eb5ed5e
        linux("rt_sigaction"),
        linux("rt_sigprocmask"),
        linux("rt_sigqueueinfo"),
        linux("rt_sigsuspend"),
        linux("rt_sigtimedwait"),
        linux("select"),
        linux("sigaltstack"),
        linux("sigframe"),
        linux("signalfd4"),
        linux("sigpipe"),
        linux("timerfd_create"),
        linux("tkill"),
        linux("wait4"),
    ],
    cases: &[
        Case::plain("abort"),
        Case {
            name: "abort-threads",
            args: &["threads"],
            ..Case::plain("abort")
        },
        Case {
            name: "clock_nanosleep-signals",
            args: &["signals"],
            ..Case::plain("clock_nanosleep")
        },
        Case {
            name: "clone-old-signals",
            args: &["old-signals"],
            ..Case::plain("clone")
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
        Case::plain("context"),
        Case {
            name: "context-calls",
            args: &["calls"],
            ..Case::plain("context")
        },
        Case {
            name: "context-rights",
            args: &["rights"],
            ..Case::plain("context")
        },
        Case::plain("cpu_limit"),
        Case {
            name: "cpu_limit-keeps",
            args: &["keeps"],
            ..Case::plain("cpu_limit")
        },
        Case {
            name: "cpu_limit-threads",
            args: &["threads"],
            ..Case::plain("cpu_limit")
        },
        Case::plain("epoll"),
        Case {
            name: "epoll-nanoseconds",
            args: &["nanoseconds"],
            ..Case::plain("epoll")
        },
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
        Case::plain("epoll_sets"),
        Case {
            name: "epoll_sets-others",
            args: &["others"],
            ..Case::plain("epoll_sets")
        },
        Case::plain("eventfd2"),
        Case {
            name: "eventfd2-old",
            args: &["old"],
            ..Case::plain("eventfd2")
        },
        Case {
            name: "eventfd2-waits",
            args: &["waits"],
            ..Case::plain("eventfd2")
        },
        Case::plain("fork_signals"),
        Case {
            name: "fork_signals-often",
            args: &["often"],
            ..Case::plain("fork_signals")
        },
        Case {
            name: "fork_signals-queued",
            args: &["queued"],
            ..Case::plain("fork_signals")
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
        Case::plain("kill_everyone"),
        Case {
            name: "kill_everyone-init",
            args: &["init"],
            ..Case::plain("kill_everyone")
        },
        Case {
            name: "kill_everyone-threads",
            args: &["threads"],
            ..Case::plain("kill_everyone")
        },
        Case::plain("mprotect_exec"),
        Case {
            name: "mprotect_exec-others",
            args: &["others"],
            ..Case::plain("mprotect_exec")
        },
        Case::plain("orphaned_group"),
        Case::plain("pidfd_open"),
        Case {
            name: "pidfd_open-signals",
            args: &["signals"],
            ..Case::plain("pidfd_open")
        },
        Case {
            name: "poll-old-waits",
            args: &["old-waits"],
            ..Case::plain("poll")
        },
        Case {
            name: "poll-signals",
            args: &["signals"],
            ..Case::plain("poll")
        },
        Case {
            name: "poll-waits",
            args: &["waits"],
            ..Case::plain("poll")
        },
        Case {
            name: "nanosleep-signals",
            args: &["signals"],
            ..Case::plain("nanosleep")
        },
        Case {
            name: "nanosleep-stopped",
            args: &["stopped"],
            ..Case::plain("nanosleep")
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
        Case::plain("sigframe"),
        Case {
            name: "sigframe-faults",
            args: &["faults"],
            ..Case::plain("sigframe")
        },
        Case {
            name: "sigframe-restorer",
            args: &["restorer"],
            ..Case::plain("sigframe")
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
        Case::plain("sigpipe"),
        Case {
            name: "sigpipe-threads",
            args: &["threads"],
            ..Case::plain("sigpipe")
        },
        Case::plain("timerfd_create"),
        Case {
            name: "timerfd_create-expires",
            args: &["expires"],
            ..Case::plain("timerfd_create")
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
