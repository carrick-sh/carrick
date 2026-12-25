#![no_std]
#![no_main]

//! A call writes a record to a place whose end is behind the last page. The answer is EFAULT, and the manual pages don't say what is left
//! in the part that is there. Real Linux has answered that: a single number is there whole or not at all, and so is each number of some
//! records. Others get there byte by byte on x86-64. On arm64 they don't, so only `x86` asks for those.
//!
//! Each line has a sign for each place: first only one byte of the record is there, then two, and so on, up to all but one. Then comes
//! the answer.

mod shared;
use shared::*;

const GETTIMEOFDAY: u64 = number(96, 169);
const PARENT_SETTID: u64 = 0x10_0000;
const CHILD_SETTID: u64 = 0x100_0000;

/// One page, and behind it there is nothing.
struct Last(*mut u8);
impl Last {
    fn new() -> Last {
        const READ_WRITE: u64 = 3;
        const PRIVATE_ANONYMOUS: u64 = 0x22;
        let len = 2 * PAGE as u64;
        let args = [0, len, READ_WRITE, PRIVATE_ANONYMOUS, u64::MAX];
        let at = must(call(MMAP, args));
        must(call(MUNMAP, [at + PAGE as u64, PAGE as u64]));
        Last(at as *mut u8)
    }
    /// The address with so many bytes in front of the hole.
    fn with(&self, bytes: usize) -> u64 {
        self.0.wrapping_add(PAGE - bytes) as u64
    }
    fn fill(&self, with: u8) {
        for n in 0..PAGE {
            // SAFETY: this page is ours alone, and nobody has a reference to it.
            unsafe { self.0.add(n).write_volatile(with) }
        }
    }
    /// Which of the last bytes aren't as before.
    fn changed(&self, bytes: usize, before: u8, changed: &mut [bool; LONGEST]) {
        for (n, one) in changed.iter_mut().enumerate().take(bytes) {
            // SAFETY: as above.
            *one |= unsafe { self.0.add(PAGE - bytes + n).read_volatile() } != before
        }
    }
}
const LONGEST: usize = 400;

/// Asks for a record of so many bytes at each place, twice, because a byte may get the value that it had. A long one is asked for at
/// each second place, or each third, and so on.
fn ask(words: &[u8], size: usize, mut asks: impl FnMut(u64) -> i64) {
    let last = Last::new();
    let mut line = [b' '; 80];
    line[..words.len()].copy_from_slice(words);
    let step = size.div_ceil(40);
    let places = (1..size).step_by(step);
    let mut answer = 0;
    for (there, sign) in places.zip(&mut line[words.len()..]) {
        let mut changed = [false; LONGEST];
        for before in [OLD, !OLD] {
            last.fill(before);
            answer = asks(last.with(there));
            last.changed(there, before, &mut changed)
        }
        *sign = sign_of(&changed[..there])
    }
    // A space stays before the answer.
    let end = words.len() + (1..size).step_by(step).count() + 1;
    say(&line[..end], answer)
}
/// All that is there has been written, or only some of it, or nothing.
fn sign_of(changed: &[bool]) -> u8 {
    if changed.iter().all(|one| *one) {
        b'*'
    } else if changed.iter().any(|one| *one) {
        b'+'
    } else {
        b'.'
    }
}
/// 0 for a number that is no error, because it's another one each time.
fn no_error(answer: i64) -> i64 {
    answer.min(0)
}
fn a_child_that_ends() -> u64 {
    let child = fork();
    if child == 0 {
        exit(0x47)
    }
    child
}
/// This answer, if there is no child any more.
fn has_gone(answer: i64) -> i64 {
    const ANY: u64 = u64::MAX;
    const ECHILD: i64 = -10;
    match call(WAIT4, [ANY]) {
        ECHILD => answer,
        child => child,
    }
}
/// The last two arguments are the other way round on arm64: clone(2).
fn clone(flags: u64, parents: u64, childs: u64) -> u64 {
    let args = if cfg!(target_arch = "x86_64") {
        [flags | SIGCHLD, 0, parents, childs, 0]
    } else {
        [flags | SIGCHLD, 0, parents, 0, childs]
    };
    must(call(CLONE, args))
}

fn numbers() {
    title(b"one number, and nothing (.), some (+) or all (*) of what is there is written");
    ask(b"  wait4, how it ended ", 4, |at| {
        let child = a_child_that_ends();
        has_gone(no_error(call(WAIT4, [child, at])))
    });
    ask(b"  clone, for the parent ", 4, |at| {
        let child = clone(PARENT_SETTID, at, 0);
        if child == 0 {
            exit(0)
        }
        end_of(child).into()
    });
    ask(b"  get_robust_list, where it is ", 8, |at| {
        let mut len = 0u64;
        call(GET_ROBUST_LIST, [0, at, &raw mut len as u64])
    });
    ask(b"  get_robust_list, how long ", 8, |at| {
        let mut head = 0u64;
        call(GET_ROBUST_LIST, [0, &raw mut head as u64, at])
    });
    // Only the child has what is written there.
    let last = Last::new();
    for there in 1..4 {
        last.fill(OLD);
        let child = clone(CHILD_SETTID, 0, last.with(there));
        if child == 0 {
            let mut changed = [false; LONGEST];
            last.changed(there, OLD, &mut changed);
            exit(changed.iter().filter(|one| **one).count() as u64)
        }
        say(
            b"  clone, for the child, so many bytes ",
            (end_of(child) >> 8).into(),
        )
    }
}
fn numbers_of_a_record() {
    title(b"more than one number, one after the other");
    ask(b"  gettimeofday ", 16, |at| call(GETTIMEOFDAY, [at]));
    ask(b"  waitid ", 28, |at| {
        a_child_that_ends();
        const ANYBODY: u64 = 0;
        const EXITED: u64 = 4;
        has_gone(call(WAITID, [ANYBODY, 0, at, EXITED]))
    })
}
#[cfg(target_arch = "x86_64")]
fn only_x86() {
    title(b"arm64 doesn't have these");
    const TIME: u64 = 201;
    ask(b"  time ", 8, |at| no_error(call(TIME, [at])));
    const ARCH_PRCTL: u64 = 158;
    const ARCH_GET_FS: u64 = 0x1003;
    ask(b"  arch_prctl, where a segment begins ", 8, |at| {
        call(ARCH_PRCTL, [ARCH_GET_FS, at])
    });
    bytes_of_a_record()
}
/// On arm64 some of the bytes that have a place are missing at most lengths. Which ones is up to how its kernel copies.
#[cfg(target_arch = "x86_64")]
fn bytes_of_a_record() {
    const RT_SIGPROCMASK: u64 = 14;
    const UNAME: u64 = 63;
    const RT_SIGPENDING: u64 = 127;
    const SIGALTSTACK: u64 = 131;
    const SCHED_GETAFFINITY: u64 = 204;
    const CLOCK_GETTIME: u64 = 228;
    const CLOCK_GETRES: u64 = 229;
    title(b"byte by byte");
    ask(b"  gettimeofday, its zone ", 8, |at| {
        call(GETTIMEOFDAY, [0, at])
    });
    ask(b"  clock_gettime ", 16, |at| call(CLOCK_GETTIME, [0, at]));
    ask(b"  clock_getres ", 16, |at| call(CLOCK_GETRES, [0, at]));
    ask(b"  pipe2 ", 8, |at| call(PIPE2, [at]));
    const EIGHT: u64 = 8;
    ask(b"  rt_sigpending ", 8, |at| {
        call(RT_SIGPENDING, [at, EIGHT])
    });
    ask(b"  rt_sigprocmask ", 8, |at| {
        call(RT_SIGPROCMASK, [0, 0, at, EIGHT])
    });
    ask(b"  rt_sigaction ", 32, |at| {
        call(RT_SIGACTION, [10, 0, at, EIGHT])
    });
    ask(b"  sigaltstack ", 24, |at| call(SIGALTSTACK, [0, at]));
    ask(b"  prlimit64 ", 16, |at| call(PRLIMIT64, [0, 7, 0, at]));
    ask(b"  sched_getaffinity ", 8, |at| {
        no_error(call(SCHED_GETAFFINITY, [0, EIGHT, at]))
    });
    // It has 16 bytes more than on arm64, and they are the last ones.
    ask(b"  fstat ", 144, |at| call(FSTAT, [0, at]));
    ask(b"  sysinfo ", 112, |at| call(SYSINFO, [at]));
    ask(b"  uname ", 390, |at| call(UNAME, [at]));
}
#[cfg(target_arch = "aarch64")]
fn only_x86() {
    title(b"this CPU has neither `time` nor `arch_prctl`, and doesn't copy byte by byte")
}

fn main(start: Start) {
    match start.part {
        b"" => {
            numbers();
            numbers_of_a_record()
        }
        b"x86" => only_x86(),
        _ => no_such_part(),
    }
}
