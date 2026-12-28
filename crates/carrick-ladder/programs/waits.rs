#![no_std]
#![no_main]

//! What `wait4` and `waitid` say when something is wrong with them, and what they have done by then. wait(2) has an error for each
//! mistake, but it doesn't say which one a program hears that makes two, or whether a child is still there whose end couldn't be
//! told.

use core::{arch::asm, panic::PanicInfo};

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    exit(99)
}

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "mov rdi, rsp",
    "call {main}",
    main = sym main,
);
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "mov x0, sp",
    "bl {main}",
    main = sym main,
);

/// The number of each call on x86-64 and on arm64: syscalls(2).
const fn number(x86: u64, arm: u64) -> u64 {
    if cfg!(target_arch = "x86_64") {
        x86
    } else {
        arm
    }
}
const READ: u64 = number(0, 63);
const WRITE: u64 = number(1, 64);
const CLOSE: u64 = number(3, 57);
const CLONE: u64 = number(56, 220);
const WAIT4: u64 = number(61, 260);
const EXIT_GROUP: u64 = number(231, 94);
const WAITID: u64 = number(247, 95);
const PIPE2: u64 = number(293, 59);

/// What isn't given is 0.
fn call<const N: usize>(n: u64, args: [u64; N]) -> i64 {
    let arg = |which: usize| args.get(which).copied().unwrap_or(0);
    let answer;
    #[cfg(target_arch = "x86_64")]
    // SAFETY: each caller below gives it memory of its own.
    unsafe {
        asm!("syscall", inlateout("rax") n => answer, in("rdi") arg(0), in("rsi") arg(1), in("rdx") arg(2),
            in("r10") arg(3), in("r8") arg(4), in("r9") arg(5), lateout("rcx") _, lateout("r11") _)
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: each caller below gives it memory of its own.
    unsafe {
        asm!("svc #0", in("x8") n, inlateout("x0") arg(0) => answer, in("x1") arg(1), in("x2") arg(2),
            in("x3") arg(3), in("x4") arg(4), in("x5") arg(5))
    }
    answer
}
fn exit(code: u64) -> ! {
    call(EXIT_GROUP, [code]);
    loop {}
}
/// Its answer, or this program ends with 1.
fn must(answer: i64) -> u64 {
    if answer < 0 {
        exit(1)
    }
    answer as u64
}
/// The words, a number and a newline, all in one `write`.
fn say(words: &[u8], number: i64) {
    let mut line = [0; 128];
    let mut at = line.len() - 1;
    line[at] = b'\n';
    let mut rest = number.unsigned_abs();
    loop {
        at -= 1;
        line[at] = b'0' + (rest % 10) as u8;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    if number < 0 {
        at -= 1;
        line[at] = b'-';
    }
    for &byte in words.iter().rev() {
        at -= 1;
        line[at] = byte;
    }
    let line = &line[at..];
    if call(WRITE, [1, line.as_ptr() as u64, line.len() as u64]) != line.len() as i64 {
        exit(1)
    }
}
/// All that `fork` asks of `clone`: a signal when the child ends.
const SIGCHLD: u64 = 17;
/// 0 in the child, and the child's number in its parent.
fn fork() -> u64 {
    must(call(CLONE, [SIGCHLD]))
}
/// Its reading end, and its writing end.
fn pipe() -> [u64; 2] {
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64]));
    ends.map(u64::from)
}
fn close(end: u64) {
    must(call(CLOSE, [end]));
}
/// How many bytes came, 0 or 1.
fn take(from: u64) -> i64 {
    let mut byte = 0u8;
    call(READ, [from, &raw mut byte as u64, 1])
}

const WNOHANG: u64 = 1;
const WSTOPPED: u64 = 2;
const WEXITED: u64 = 4;
const WNOWAIT: u64 = 1 << 24;
/// What `waitid` waits for.
const ALL: u64 = 0;
const PID: u64 = 1;
const GROUP: u64 = 2;
const PIDFD: u64 = 3;
/// Nothing is ever mapped here.
const NOWHERE: u64 = 8;
const MINUS_1: u64 = u64::MAX;

/// `siginfo_t`, as far as `waitid` fills it in.
#[repr(C)]
struct Info {
    signal: i32,
    error: i32,
    code: i32,
    _gap: i32,
    pid: i32,
    user: u32,
    status: i32,
    _rest: [i32; 25],
}
/// Nothing in it is 0, so that one sees what becomes 0.
fn info() -> Info {
    Info {
        signal: -7,
        error: -7,
        code: -7,
        _gap: -7,
        pid: -7,
        user: 7,
        status: -7,
        _rest: [-7; 25],
    }
}
fn waitid(kind: u64, id: u64, options: u64) -> i64 {
    let mut info = info();
    call(WAITID, [kind, id, &raw mut info as u64, options, 0])
}
fn wait4(child: u64, options: u64) -> i64 {
    call(WAIT4, [child, 0, options, 0])
}

fn without_a_child() {
    say(b"waitid, any child ", waitid(ALL, 0, WEXITED));
    say(
        b"waitid, any child, at once ",
        waitid(ALL, 0, WEXITED | WNOHANG),
    );
    say(b"waitid, no options ", waitid(ALL, 0, 0));
    say(b"waitid, no kind of end ", waitid(ALL, 0, WNOHANG));
    say(b"waitid, an unknown option ", waitid(ALL, 0, WEXITED | 16));
    say(b"waitid, an unknown kind ", waitid(9, 1, WEXITED));
    say(b"waitid, process 0 ", waitid(PID, 0, WEXITED));
    say(b"waitid, process -1 ", waitid(PID, MINUS_1, WEXITED));
    say(b"waitid, itself ", waitid(PID, 1, WEXITED));
    say(b"waitid, nobody ", waitid(PID, 77, WEXITED));
    say(b"waitid, group 0 ", waitid(GROUP, 0, WEXITED));
    say(b"waitid, group -1 ", waitid(GROUP, MINUS_1, WEXITED));
    say(b"waitid, nobody's group ", waitid(GROUP, 77, WEXITED));
    say(b"waitid, descriptor -1 ", waitid(PIDFD, MINUS_1, WEXITED));
    say(b"waitid, a missing descriptor ", waitid(PIDFD, 99, WEXITED));
    say(
        b"waitid, a descriptor of something else ",
        waitid(PIDFD, 0, WEXITED),
    );
    say(
        b"waitid, a missing descriptor, no options ",
        waitid(PIDFD, 99, 0),
    );
    say(b"waitid, nobody, no options ", waitid(PID, 77, 0));
    say(
        b"waitid, nobody, nowhere to tell ",
        call(WAITID, [PID, 77, NOWHERE, WEXITED, 0]),
    );
    say(
        b"waitid, no options, nowhere to tell ",
        call(WAITID, [ALL, 0, NOWHERE, 0, 0]),
    );
    say(
        b"waitid, nobody, nowhere for its use ",
        call(WAITID, [PID, 77, 0, WEXITED, NOWHERE]),
    );
    say(b"wait4, any child ", wait4(MINUS_1, 0));
    say(b"wait4, WEXITED ", wait4(MINUS_1, WEXITED));
    say(b"wait4, WNOWAIT ", wait4(MINUS_1, WNOWAIT));
    // i32::MIN, which has no group of the same number.
    let least = i32::MIN as u64;
    say(b"wait4, the least number ", wait4(least, 0));
    say(
        b"wait4, the least number, an unknown option ",
        wait4(least, 16),
    );
    say(b"wait4, nobody, an unknown option ", wait4(77, 16));
    say(
        b"wait4, nobody, nowhere to tell ",
        call(WAIT4, [77, NOWHERE, 0, 0]),
    );
}

/// A child that has ended with 3.
fn ended() -> u64 {
    let child = fork();
    if child == 0 {
        exit(3)
    }
    must(waitid(PID, child, WEXITED | WNOWAIT));
    child
}
/// 1 if the call says this child's number, and else what it says.
fn is(answer: i64, child: u64) -> i64 {
    if answer == child as i64 { 1 } else { answer }
}
/// Whether somebody can still wait for it, and if so, nobody can any more.
fn still_there(child: u64) {
    say(b"  it's still there ", is(wait4(child, WNOHANG), child));
}

fn with_a_child_that_ended() {
    let child = ended();
    for _ in 0..2 {
        let mut told = info();
        let all = [PID, child, &raw mut told as u64, WEXITED | WNOWAIT, 0];
        say(b"waitid, a look ", call(WAITID, all));
        say(b"  signal ", told.signal as i64);
        say(b"  error ", told.error as i64);
        say(b"  code ", told.code as i64);
        say(b"  its number ", is(told.pid as i64, child));
        say(b"  user ", told.user as i64);
        say(b"  status ", told.status as i64);
    }
    let mut told = info();
    let stopped = [PID, child, &raw mut told as u64, WSTOPPED | WNOHANG, 0];
    say(b"waitid, only if it stopped ", call(WAITID, stopped));
    say(b"  signal ", told.signal as i64);
    say(b"  number ", told.pid as i64);
    say(
        b"waitid, a look, nowhere to tell ",
        call(WAITID, [PID, child, NOWHERE, WEXITED | WNOWAIT, 0]),
    );
    say(
        b"waitid, nowhere to tell ",
        call(WAITID, [PID, child, NOWHERE, WEXITED, 0]),
    );
    still_there(child);
    let child = ended();
    say(
        b"waitid, a look, nowhere for its use ",
        call(WAITID, [PID, child, 0, WEXITED | WNOWAIT, NOWHERE]),
    );
    say(
        b"waitid, nowhere for its use ",
        call(WAITID, [PID, child, 0, WEXITED, NOWHERE]),
    );
    still_there(child);
    let child = ended();
    say(
        b"waitid, nothing to tell ",
        call(WAITID, [PID, child, 0, WEXITED, 0]),
    );
    still_there(child);
    let child = ended();
    say(
        b"wait4, nowhere to tell ",
        call(WAIT4, [child, NOWHERE, 0, 0]),
    );
    still_there(child);
    let child = ended();
    let mut status = 0u32;
    let nowhere = [child, &raw mut status as u64, 0, NOWHERE];
    say(b"wait4, nowhere for its use ", call(WAIT4, nowhere));
    say(b"  status ", status as i64);
    still_there(child);
}

fn with_a_child_that_lives() {
    let [end, ours] = pipe();
    let child = fork();
    if child == 0 {
        // Until process 1 closes its end.
        close(ours);
        must(take(end));
        exit(4)
    }
    let mut told = info();
    let at_once = [PID, child, &raw mut told as u64, WEXITED | WNOHANG, 0];
    say(b"waitid, not yet ", call(WAITID, at_once));
    say(b"  signal ", told.signal as i64);
    say(b"  error ", told.error as i64);
    say(b"  code ", told.code as i64);
    say(b"  number ", told.pid as i64);
    say(b"  user ", told.user as i64);
    say(b"  status ", told.status as i64);
    say(
        b"waitid, not yet, nowhere to tell ",
        call(WAITID, [PID, child, NOWHERE, WEXITED | WNOHANG, 0]),
    );
    say(
        b"waitid, not yet, nowhere for its use ",
        call(WAITID, [PID, child, 0, WEXITED | WNOHANG, NOWHERE]),
    );
    let mut status = 7u32;
    say(
        b"wait4, not yet ",
        call(WAIT4, [child, &raw mut status as u64, WNOHANG, 0]),
    );
    say(b"  status ", status as i64);
    say(
        b"wait4, not yet, nowhere to tell ",
        call(WAIT4, [child, NOWHERE, WNOHANG, 0]),
    );
    close(ours);
    say(
        b"wait4, its end ",
        is(call(WAIT4, [child, &raw mut status as u64]), child),
    );
    say(b"  status ", status as i64);
}

extern "C" fn main(_: *const u64) -> ! {
    without_a_child();
    with_a_child_that_ended();
    with_a_child_that_lives();
    exit(0)
}
