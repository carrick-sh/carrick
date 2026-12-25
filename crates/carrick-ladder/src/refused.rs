//! What a program does on a Linux that lacks one of its calls. `native::Linux::refuse_each` asks, and the records say it.
//!
//! A program that is refused a call has to say something else than its record, or the record would also be right for a
//! kernel that can't do it. It has to end too, for a run that never ends says nothing about where it went wrong.
//!
//! `exit` and `exit_group` are refused to nobody. A program can't say that they failed. With one thread it ends all the
//! same, because the C library asks for the other one next. With several, and without a C library, it hangs.
//!
//! This doesn't show everything. The call answers ENOSYS here. A kernel that answers 0 and does nothing is another
//! mistake, and only what a program looks at afterwards finds it. And if the C library makes a call as well, a program
//! may fail there, long before it comes to its own.

use crate::programs::{Case, TargetArch, source_path};
use carrick_wire::wrong;
use std::{collections::BTreeMap, fs, io};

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

/// The cases of slice 2 that nobody has refused a call yet. **Whether they would notice a missing one, nobody knows.** All else
/// about their records is checked.
///
/// Slice 2's last pieces land one after another, and each brings programs with records from before. They would all wait for each
/// other if they had to be recorded again first. So for as long, a name may be here instead. It goes as soon as its records
/// have the answers, and the whole list goes when slice 2 closes: <https://github.com/carrick-sh/carrick/issues/4823>.
pub const NOT_ASKED_YET: &[&str] = &[
    "carries",
    "mappings",
    "mappings-child",
    "packs",
    "signals",
    "strikes",
    "targets",
];

/// What is wrong with such a list. For each case of slice 2, `lacking` has the CPUs whose record lacks the answers.
pub fn not_asked_yet(list: &[&str], lacking: &BTreeMap<&str, Vec<&str>>) -> Vec<String> {
    let mut wrong = Vec::new();
    for (name, cpus) in lacking {
        if !cpus.is_empty() && !list.contains(name) && !wrong!(NobodyIsMissedOnTheList) {
            wrong.push(format!(
                "nobody has refused {name} its calls on {}. The test `native_linux_agrees_with_the_record` does that on \
                 GitHub, on both CPUs, and prints the records to commit. If that can't wait, and only \
                 until slice 2 closes: put it into NOT_ASKED_YET in src/refused.rs",
                cpus.join(" and ")
            ))
        }
    }
    for name in list {
        match lacking.get(name) {
            None => wrong.push(format!(
                "slice 2 has no case {name}: take it off NOT_ASKED_YET in src/refused.rs"
            )),
            Some(cpus) if cpus.is_empty() && !wrong!(TheListKeepsWhoIsDone) => wrong.push(format!(
                "the records of {name} have the answers: take it off NOT_ASKED_YET in src/refused.rs"
            )),
            Some(_) => {}
        }
    }
    wrong
}

/// A case whose calls nobody can hear yet.
#[derive(Debug)]
pub struct Unheard {
    pub case: &'static str,
    /// It has to leave this list before this slice begins.
    pub until: u8,
}
const fn until_5(case: &'static str) -> Unheard {
    Unheard { case, until: 5 }
}
/// The cases of later slices that get signals on purpose, again and again. **What they answer is recorded and checked as ever. Which
/// calls they make isn't, and nobody knows whether they would notice a missing one.**
///
/// Whoever listens keeps each call waiting for a moment. A signal with a handler ends that wait, and the call says EINTR, which
/// Linux never says there otherwise. So the case says something else, by chance: <https://github.com/carrick-sh/carrick/issues/4895>.
///
/// It isn't for a case of slice 2, or for any that has to pass. Whether a case could leave the list, no test says: it goes wrong only
/// now and then, so a few good runs prove nothing.
pub const UNHEARD: &[Unheard] = &[
    until_5("clock_nanosleep-signals"),
    until_5("epoll-signals"),
    until_5("futex-pi-signals"),
    until_5("rt_sigaction-handler"),
    until_5("rt_sigtimedwait-sleeps"),
    until_5("select-old"),
    until_5("wait4-signals"),
];
/// Whether nobody listens to this case.
pub fn is_unheard(case: &str) -> bool {
    UNHEARD.iter().any(|unheard| unheard.case == case)
}
/// What is wrong with such a list. `early` has the cases of each slice that hasn't begun, and whether a record of theirs has a list of
/// calls.
pub fn unheard(list: &[Unheard], early: &BTreeMap<&str, (u8, bool)>) -> Vec<String> {
    let mut wrong = Vec::new();
    for Unheard { case, until } in list {
        match early.get(case) {
            None if wrong!(AnybodyMayGoUnheard) => {}
            None => wrong.push(format!(
                "{case} is no case of a later slice. Whoever has to pass needs a list of its calls. Take it off UNHEARD in \
                 src/refused.rs (#4895)"
            )),
            Some((slice, _)) if slice != until => wrong.push(format!(
                "{case} is of slice {slice}, and has to leave UNHEARD in src/refused.rs before that, not before slice {until}"
            )),
            Some((_, true)) => wrong.push(format!(
                "a record of {case} has a list of its calls: take it off UNHEARD in src/refused.rs, or the list out of the record"
            )),
            Some(_) => {}
        }
    }
    wrong
}
/// So that nobody believes they were asked.
pub fn say_who_is_unheard() -> String {
    let names: Vec<_> = UNHEARD.iter().map(|unheard| unheard.case).collect();
    format!(
        "NOT ASKED: {} cases of later slices have no list of their calls (#4895): {}",
        names.len(),
        names.join(" ")
    )
}

/// The cases that make no other calls than `exit` and `exit_group`, or only ones that Linux doesn't have either.
pub const NEED_NOTHING: &[&str] = &["calls", "fault"];

/// The cases that make millions of calls, too many for `refuses` to hear them all. Their source is one loop with one call, so
/// what it does hear is all there is.
pub const MILLIONS: &[&str] = &["calls", "lines"];

/// `write`. Nothing else prints in our programs, and for many it is the last call that they make.
const WRITE: Number = both(1, 64);
/// Whether a call is missing from what `refuses calls` heard of a program that printed something: then it lost the last one.
pub fn lost_the_last(calls: &[u32], arch: TargetArch) -> bool {
    let write = WRITE.on(arch).expect("both CPUs have it");
    !calls.contains(&write) && !wrong!(ALostCallIsFine)
}

/// Who may miss a call without saying so.
#[derive(Clone, Copy, Debug)]
pub enum Whose {
    /// Every program whose own source doesn't ask for it. Then it is the C library or the standard library that does.
    Libraries,
    /// These cases, even if they ask themselves.
    Cases(&'static [&'static str]),
}
use Whose::{Cases, Libraries};

/// A call that a program may miss without saying so.
#[derive(Clone, Copy, Debug)]
pub struct Exception {
    pub name: &'static str,
    pub call: Number,
    pub why: &'static str,
    pub whose: Whose,
}
const fn libraries(name: &'static str, call: Number, why: &'static str) -> Exception {
    Exception {
        name,
        call,
        why,
        whose: Libraries,
    }
}
/// Every other call that a program makes is there because the program asks something.
pub const EXCEPTIONS: &[Exception] = &[
    libraries("set_tid_address", both(218, 96), "before `main`"),
    libraries("sigaltstack", both(131, 132), "before `main` and behind it"),
    libraries(
        "rt_sigprocmask",
        both(14, 135),
        "in the C library's `fork` and `abort`",
    ),
    libraries(
        "brk",
        both(12, 214),
        "the C library's heap then takes `mmap`",
    ),
    libraries("munmap", both(11, 215), "of what isn't needed any more"),
    libraries("close", both(3, 57), "of what isn't needed any more"),
    libraries(
        "fcntl",
        both(72, 25),
        "the C library's `open` says once more that a file closes on exec",
    ),
    Exception {
        name: "fstat",
        call: both(5, 80),
        why: "fstat: the standard library asks how long a file is, only to have enough room",
        whose: Cases(&["etchostnamefile"]),
    },
    Exception {
        name: "futex",
        call: both(202, 98),
        why: "futex: where the C library waits for a lock or for a thread, it then asks again and again",
        whose: Cases(&[
            "altstacktid",
            "clonefsumask",
            "exitgroupmainthreads",
            "exitgroupthreads",
            "forkexecpthread",
            "forkstackstorm",
            "manythreads",
            "mtidlesleep",
            "procladder_mixed",
            "schedaffinitysibling",
            "schedaffinitythreads",
            "stackgrowmain",
            "threadbarrier",
            "threadrecycle",
            "threadspawn",
            "tlsswitch",
            "vforkexecthread",
        ]),
    },
    Exception {
        name: "gettid",
        call: both(186, 178),
        why: "gettid: the standard library wants it for a lock, and is content with any number",
        whose: Cases(&[
            "clonefsumask",
            "exitgroupmainthreads",
            "exitgroupthreads",
            "forkfpreclaim",
            "forkstackstorm",
            "manythreads",
            "mtidlesleep",
            "procladder_mixed",
            "schedaffinitythreads",
            "stackgrowmain",
            "vforkexecthread",
        ]),
    },
    Exception {
        name: "sched_yield",
        call: both(24, 124),
        why: "sched_yield, which only lets others go first",
        whose: Cases(&[
            "forkfpreclaim",
            "forkstackstorm",
            "pipes",
            "sharedanonfutexfork",
            "sleepers",
            "tlsswitch",
        ]),
    },
    Exception {
        name: "prlimit64",
        call: both(302, 261),
        why: "prlimit64: the C library then asks with the older `getrlimit`",
        whose: Cases(&[
            "nofiledefault",
            "recursionguard",
            "rlimitnofile",
            "rlimitroundtrip",
            "stackgrowmain",
        ]),
    },
    Exception {
        name: "nanosleep",
        call: both(35, 101),
        why: "nanosleep, which only gives others the time to go wrong",
        whose: Cases(&[
            "forkcowwaitoutput",
            "pidnsorphanreap",
            "threadspawn",
            "vforkvmshare",
        ]),
    },
    Exception {
        name: "prctl",
        call: both(157, 167),
        why: "prctl: without it the machine may make core dumps, and nobody reads them",
        whose: Cases(&["mprotect", "mprotect-file", "mprotect-kinds"]),
    },
    Exception {
        name: "openat",
        call: both(257, 56),
        why: "openat: it opens nothing but `/proc`, and carrick says ENOSYS there too. Slice 3 brings that, and takes these two off",
        whose: Cases(&["regroup", "regroup-ignored"]),
    },
    Exception {
        name: "pipe2",
        call: Number {
            x86_64: Some(293),
            aarch64: None,
        },
        why: "pipe2: the C library then takes the older `pipe`, which arm64 doesn't have",
        whose: Cases(&["execpipe"]),
    },
    Exception {
        name: "clock_nanosleep",
        call: both(230, 115),
        why: "clock_nanosleep: a thread is asleep when the program ends, or hasn't got that far",
        whose: Cases(&["exitgroupmainthreads", "exitgroupthreads"]),
    },
];
/// What a call is called, if an exception names it. Otherwise it is its number.
pub fn name(call: u32, arch: TargetArch) -> String {
    let mut all = EXCEPTIONS.iter();
    let one = all.find(|one| one.call.on(arch) == Some(call));
    one.map_or_else(|| format!("call {call}"), |one| one.name.to_owned())
}
/// Whether this case may print its record on a Linux without this call.
pub fn needs_no_notice(case: &Case, call: u32, arch: TargetArch) -> io::Result<bool> {
    for one in EXCEPTIONS {
        if one.call.on(arch) != Some(call) {
            continue;
        }
        let may = match one.whose {
            Libraries => !asks_itself(&fs::read_to_string(source_path(case.spec()))?, one.name),
            Cases(cases) => cases.contains(&case.name),
        };
        if may {
            return Ok(true);
        }
    }
    Ok(wrong!(NobodyNeedsItsCalls))
}
/// Whether a program names this call somewhere else than in a comment: as `close`, `SYS_close` or `CLOSE`.
fn asks_itself(source: &str, call: &str) -> bool {
    let short = |name: &str| {
        let name = name.to_lowercase();
        let name = name.trim_start_matches("sys_").trim_start_matches("rt_");
        name.to_owned()
    };
    let call = short(call);
    let code = source.lines().filter_map(|line| line.split("//").next());
    let mut words = code.flat_map(|line| line.split(|c: char| !c.is_alphanumeric() && c != '_'));
    words.any(|word| short(word) == call)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `done` has its answers on both CPUs, `half` on one, and `new` on none.
    fn wrong_with(list: &[&str]) -> Vec<String> {
        let lacking = [
            ("done", vec![]),
            ("half", vec!["aarch64"]),
            ("new", vec!["x86_64", "aarch64"]),
        ];
        not_asked_yet(list, &BTreeMap::from(lacking))
    }
    #[test]
    fn who_isnt_asked_is_on_the_list() {
        assert_eq!(wrong_with(&["half", "new"]), [""; 0]);
        let wrong = wrong_with(&["half"]);
        assert!(
            wrong.len() == 1 && wrong[0].starts_with("nobody has refused new its calls"),
            "nobody misses `new`: {wrong:?}"
        );
        let wrong = wrong_with(&["new"]);
        assert!(
            wrong.len() == 1
                && wrong[0].starts_with("nobody has refused half its calls on aarch64"),
            "nobody misses `half`: {wrong:?}"
        );
    }
    #[test]
    fn whoever_has_been_asked_leaves_the_list() {
        let wrong = wrong_with(&["done", "half", "new"]);
        assert!(
            wrong.len() == 1 && wrong[0].starts_with("the records of done have the answers"),
            "`done` can stay: {wrong:?}"
        );
    }
    #[test]
    fn the_list_has_no_unknown_name() {
        let wrong = wrong_with(&["half", "new", "nobody"]);
        assert!(
            wrong.len() == 1 && wrong[0].starts_with("slice 2 has no case nobody"),
            "{wrong:?}"
        );
    }

    /// Slice 2's cases aren't early, and neither is one whose slice has begun.
    #[test]
    fn only_a_later_slice_has_cases_that_nobody_hears() {
        let early = BTreeMap::from([("signals5", (5, false)), ("heard5", (5, true))]);
        let wrong = |case, until| unheard(&[Unheard { case, until }], &early).join("\n");
        assert_eq!(wrong("signals5", 5), "");
        let of_slice_2 = wrong("wait4", 5);
        assert!(
            of_slice_2.contains("Whoever has to pass"),
            "`wait4` can go unheard"
        );
        assert!(wrong("signals5", 6).contains("is of slice 5"));
        assert!(wrong("heard5", 5).contains("has a list of its calls"));
    }

    #[test]
    fn a_program_asks_itself_if_it_names_the_call() {
        for code in [
            "libc::close(fd);",
            "libc::syscall(libc::SYS_close, fd)",
            "must(call(CLOSE, [end])); // close",
        ] {
            assert!(asks_itself(code, "close"), "{code}")
        }
        assert!(asks_itself("libc::sigprocmask(how,", "rt_sigprocmask"));
        for code in ["// libc::close(fd)", "a_close()", "closed", "drop(file)"] {
            assert!(!asks_itself(code, "close"), "{code}")
        }
    }
}
