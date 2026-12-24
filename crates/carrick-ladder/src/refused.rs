//! What a program does on a Linux that lacks one of its calls. `native::Linux::refuse_each` asks, and the records say it.
//!
//! A program that is refused a call has to say something else than its record, or the record would also be right for a
//! kernel that can't do it. It has to end too, for a run that never ends says nothing about where it went wrong.
//!
//! This doesn't show everything. The call answers ENOSYS here. A kernel that answers 0 and does nothing is another
//! mistake, and only what a program looks at afterwards finds it. And if the C library makes a call as well, a program
//! may fail there, long before it comes to its own.

use crate::programs::{Case, TargetArch, source_path};
use carrick_wire::wrong;
use std::{fs, io};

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
/// `exit` and `exit_group`, which nobody is refused. A program can't say that they failed. With one thread it ends all the
/// same, because the C library asks for the other one next. With several, and without a C library, it hangs.
pub const NEVER_RETURN: &[Number] = &[both(60, 93), both(231, 94)];

/// The cases that make no other calls than those, or only ones that Linux doesn't have either.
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
            "futexextra",
            "futexprivatewakeexact",
            "futexrequeue",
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
            "futexextra",
            "futexprivatewakeexact",
            "futexrequeue",
            "pipes",
            "sharedanonfutexfork",
            "sleepers",
            "storm",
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
