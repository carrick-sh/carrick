#![no_std]
#![no_main]

//! How long one `kill(-1)` keeps another CPU waiting. A spike, not for review.
//!
//! Process 1 makes a sender and 2,000 others. They sleep at a pipe, or all of them wait for a CPU. Then the sender calls `kill(-1)`
//! on one CPU, and process 1 makes one call after the other on the other one and keeps the longest time between two.
//!
//! `spike/build.sh` builds it for both CPUs.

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
const PIPE2: u64 = number(293, 59);
const GETPPID: u64 = number(110, 173);
const KILL: u64 = number(62, 129);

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
fn pipe(flags: u64) -> [u64; 2] {
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64, flags]));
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

fn now() -> u64 {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: it only reads the counter.
    unsafe {
        let (low, high): (u64, u64);
        asm!("lfence", "rdtsc", out("rax") low, out("rdx") high);
        high << 32 | low
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: it only reads the counter.
    unsafe {
        let now: u64;
        asm!("isb", "mrs {}, cntvct_el0", out(reg) now);
        now
    }
}
/// How often it ticks in a second, or 0 if only the host knows.
fn hertz() -> i64 {
    #[cfg(target_arch = "x86_64")]
    return 0;
    #[cfg(target_arch = "aarch64")]
    // SAFETY: it only reads that.
    unsafe {
        let hertz: i64;
        asm!("mrs {}, cntfrq_el0", out(reg) hertz);
        hertz
    }
}
fn spin(turns: u64) {
    (0..turns).for_each(|_| core::hint::spin_loop())
}
fn tells(to: u64, what: u64, value: u64) {
    let words = [what, value];
    must(call(WRITE, [to, words.as_ptr() as u64, 16]));
}
const ALONE: u64 = 1;
const BEGINS: u64 = 2;
const OVER: u64 = 3;
const FROM: u64 = 4;

extern "C" fn main(stack: *const u64) -> ! {
    let arg = |n: usize| {
        // SAFETY: the kernel puts the words there: a count, and then a pointer to each.
        let mut at = unsafe { *stack.add(1 + n) } as *const u8;
        let mut value = 0;
        // SAFETY: each word ends with a zero.
        while let byte @ b'0'..=b'9' = unsafe { *at } {
            value = value * 10 + u64::from(byte - b'0');
            at = at.wrapping_add(1)
        }
        value
    };
    let (members, signal, ready_kind, runs) = (arg(1), arg(2), arg(3) == 1, arg(4));
    say(b"hertz ", hertz());
    for _ in 0..runs {
        let (gate, ready, go, news) = (pipe(0), pipe(0), pipe(0), pipe(0o4000));
        if fork() == 0 {
            close(go[1]);
            close(ready[1]);
            take(go[0]);
            if ready_kind {
                // Nobody else can write into it. So all of them wake, and there is no CPU for them.
                close(gate[1])
            }
            tells(news[1], ALONE, 0);
            spin(200_000);
            tells(news[1], BEGINS, 0);
            spin(20_000);
            let from = now();
            tells(news[1], FROM, from);
            let from = now();
            let sent = call(KILL, [u64::MAX, signal]);
            let took = now() - from;
            tells(news[1], OVER, if sent == 0 { took } else { 0 });
            if signal == 0 {
                // Until nobody measures any more.
                spin(2_000_000);
                call(KILL, [u64::MAX, 9]);
            }
            exit(0)
        }
        for _ in 0..members {
            if fork() == 0 {
                close(gate[1]);
                close(ready[0]);
                give(ready[1]);
                take(gate[0]);
                exit(0)
            }
        }
        close(gate[1]);
        for _ in 0..members {
            take(ready[0]);
        }
        // The last ones have still to fall asleep.
        spin(3_000_000);
        give(go[1]);
        let (mut longest, mut quiet) = (0, 0);
        let mut from = 0;
        let mut last = now();
        let took = loop {
            call(GETPPID, []);
            let mut words = [0u64; 2];
            let got = call(READ, [news[0], words.as_mut_ptr() as u64, 16]);
            let this = now();
            longest = core::cmp::max(longest, this - last);
            last = this;
            if got == 16 {
                match words[0] {
                    ALONE => longest = 0,
                    BEGINS => (quiet, longest) = (longest, 0),
                    FROM => from = words[1],
                    _ => break words[1],
                }
                last = now()
            }
        };
        say(b"quiet ", quiet as i64);
        say(b"waits ", longest as i64);
        say(b"kill ", took as i64);
        let (mut ended, mut of_it) = (0, 0);
        let mut status = 0u32;
        while call(WAIT4, [u64::MAX, &raw mut status as u64]) > 0 {
            ended += 1;
            of_it += u64::from(status == if signal == 0 { 9 } else { signal as u32 })
        }
        say(b"gone ", (now() - from) as i64);
        say(b"of it ", of_it as i64);
        if ended != members + 1 {
            say(b"only so many have ended: ", ended as i64);
            exit(2)
        }
        for end in [gate[0], ready[0], ready[1], go[0], go[1], news[0], news[1]] {
            close(end)
        }
    }
    exit(0)
}
