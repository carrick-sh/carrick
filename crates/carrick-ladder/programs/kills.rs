#![no_std]
#![no_main]

//! What a deadly signal does to a child, and to process 1.
//!
//! The child may be computing, blocked in `read`, blocked in `wait4`, or at its end already. Or it blocks the signal, or
//! ignores it. Nobody can stop SIGKILL.
//!
//! pid_namespaces(7) says that process 1 gets only signals that it has a handler for, from inside its namespace. That goes for
//! SIGKILL too. With an argument, process 1 does to itself what that page doesn't speak of: `sigpipe` writes to a pipe that nobody
//! reads, `abort` sends itself SIGABRT, and `fault` reads where nothing is. A C library's `abort()` does more: when the signal does
//! nothing, it goes on to a fault, and that ends process 1.

use core::{arch::asm, ffi::CStr, panic::PanicInfo};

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
const RT_SIGACTION: u64 = number(13, 134);
const RT_SIGPROCMASK: u64 = number(14, 135);
const GETPID: u64 = number(39, 172);
const CLONE: u64 = number(56, 220);
const WAIT4: u64 = number(61, 260);
const KILL: u64 = number(62, 129);
const TKILL: u64 = number(200, 130);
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
/// How this child ended: wait(2) has the bits.
fn end_of(child: u64) -> u32 {
    let mut status = 0;
    if must(call(WAIT4, [child, &raw mut status as u64])) != child {
        exit(1)
    }
    status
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
fn give(to: u64) -> i64 {
    call(WRITE, [to, b".".as_ptr() as u64, 1])
}

const SIGKILL: u64 = 9;
const SIGABRT: u64 = 6;
const SIGSEGV: u64 = 11;
const SIGPIPE: u64 = 13;
const SIGTERM: u64 = 15;
const SIG_IGN: u64 = 1;
const SIG_BLOCK: u64 = 0;

/// What a child does when its signal comes.
#[derive(Clone, Copy)]
enum Busy {
    Computes,
    Reads,
    Waits,
    Ended,
    Blocks,
    Ignores,
}
use Busy::*;

/// Reads from a pipe into which nobody writes. If it goes on, everybody who could write has gone.
fn read_for_ever(pipe: [u64; 2]) -> ! {
    take(pipe[0]);
    exit(98)
}

fn child(busy: Busy, signal: u64, ready: u64, go_on: u64, never: [u64; 2]) -> ! {
    match busy {
        Computes => {
            must(give(ready));
            loop {
                core::hint::spin_loop()
            }
        }
        Reads => {
            must(give(ready));
            read_for_ever(never)
        }
        Waits => {
            let grandchild = fork();
            if grandchild == 0 {
                // It ends when process 1 closes its end.
                must(give(ready));
                take(go_on);
                exit(4)
            }
            end_of(grandchild);
            exit(98)
        }
        Ended => exit(3),
        Blocks => {
            let set = 1u64 << (signal - 1);
            must(call(
                RT_SIGPROCMASK,
                [SIG_BLOCK, &raw const set as u64, 0, 8],
            ));
        }
        Ignores => ignore(signal),
    }
    must(give(ready));
    take(go_on);
    exit(3)
}
fn ignore(signal: u64) {
    // sigaction(2). Nobody reads the last three without a handler.
    let action = [SIG_IGN, 0, 0, 0];
    call(RT_SIGACTION, [signal, action.as_ptr() as u64, 0, 8]);
}

/// Sends the signal to a child that is `busy`, and says what `kill` answers, and how the child ended.
fn kill_one(words: &[u8], busy: Busy, signal: u64) {
    let (ready, go_on, never) = (pipe(), pipe(), pipe());
    let it = fork();
    if it == 0 {
        close(ready[0]);
        close(go_on[1]);
        child(busy, signal, ready[1], go_on[0], never)
    }
    close(ready[1]);
    // One byte, or the end of the data if it ended without a word.
    take(ready[0]);
    if let Ended = busy {
        // `waitid` with WNOWAIT looks, and leaves the child for `wait4`.
        const P_PID: u64 = 1;
        const WEXITED_WNOWAIT: u64 = 4 | 0x0100_0000;
        let mut info = [0u32; 32];
        must(call(
            WAITID,
            [P_PID, it, info.as_mut_ptr() as u64, WEXITED_WNOWAIT],
        ));
    }
    // Without it, a child that computes would never end.
    let answer = must(call(KILL, [it, signal])) as i64;
    let told = |end| {
        told(words, signal, end);
        say(b"  kill answers ", answer);
    };
    if let Waits = busy {
        // The child first, and only then its own child: or that could end before the signal comes.
        let end = end_of(it);
        close(go_on[1]);
        let mut orphan = 0u32;
        must(call(WAIT4, [u64::MAX, &raw mut orphan as u64]));
        told(end);
        say(
            b"  process 1 inherits its child, which ends with ",
            (orphan >> 8).into(),
        );
    } else {
        close(go_on[1]);
        told(end_of(it));
    }
    for end in [ready[0], go_on[0], never[0], never[1]] {
        close(end)
    }
}
fn told(words: &[u8], signal: u64, end: u32) {
    let mut line = [0; 64];
    let mut len = 0;
    for &byte in words.iter().chain(b", signal ") {
        line[len] = byte;
        len += 1;
    }
    say(&line[..len], signal as i64);
    // Without the bit for a core file, which depends on the machine: core(5).
    match end & 0x7f {
        0 => say(b"  it ended with ", (end >> 8).into()),
        by => say(b"  it was ended by signal ", by.into()),
    }
}

fn children() -> ! {
    for signal in [SIGTERM, SIGKILL] {
        kill_one(b"a child that computes", Computes, signal);
        kill_one(b"a child that reads", Reads, signal);
        kill_one(b"a child that waits", Waits, signal);
        kill_one(b"a child that has ended", Ended, signal);
        kill_one(b"a child that blocks it", Blocks, signal);
        kill_one(b"a child that ignores it", Ignores, signal);
    }
    let it = fork();
    if it == 0 {
        for signal in [SIGTERM, SIGKILL] {
            say(b"a child kills process 1: ", call(KILL, [1, signal]));
        }
        exit(0)
    }
    end_of(it);
    for signal in [SIGTERM, SIGKILL] {
        say(b"process 1 kills itself: ", call(KILL, [1, signal]));
    }
    // A child that was, a number that no signal has, and only a question whether somebody is there.
    say(b"kill nobody: ", call(KILL, [it, SIGTERM]));
    say(b"kill with signal 65: ", call(KILL, [1, 65]));
    say(b"kill with signal 0: ", call(KILL, [1, 0]));
    say(b"process 1 goes on: ", call(GETPID, []));
    exit(0)
}

/// Process 1 or a child does it to itself, and says what it hears if it goes on.
fn to_itself(what: &CStr) {
    if what == c"sigpipe" {
        let pipe = pipe();
        close(pipe[0]);
        say(b"  write answers ", give(pipe[1]));
    } else if what == c"abort" {
        let me = call(GETPID, []) as u64;
        say(b"  kill answers ", call(KILL, [me, SIGABRT]));
        say(b"  tkill answers ", call(TKILL, [me, SIGABRT]));
    } else if what == c"fault" {
        // SAFETY: nothing is there, so the CPU refuses, and that is what we want.
        unsafe { core::ptr::without_provenance::<u8>(8).read_volatile() };
    } else {
        exit(2)
    }
}

extern "C" fn main(stack: *const u64) -> ! {
    // SAFETY: that's how a program's first stack is: how many arguments, and then a pointer to each.
    let (count, second) = unsafe { (*stack, *stack.add(2)) };
    let what = match count {
        1 => c"",
        // SAFETY: there are two, and each is a string.
        _ => unsafe { CStr::from_ptr(second as *const _) },
    };
    if what == c"" {
        children()
    }
    let signal = if what == c"sigpipe" {
        SIGPIPE
    } else if what == c"abort" {
        SIGABRT
    } else {
        SIGSEGV
    };
    let it = fork();
    if it == 0 {
        to_itself(what);
        exit(3)
    }
    told(b"a child does it to itself", signal, end_of(it));
    say(b"process 1 does it to itself, signal ", signal as i64);
    to_itself(what);
    say(b"process 1 goes on: ", call(GETPID, []));
    exit(5)
}
