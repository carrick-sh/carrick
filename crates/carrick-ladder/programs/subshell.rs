#![no_std]
#![no_main]

//! A child ends while its own child still forks, as when a shell starts something in a subshell and goes on. It happens 1,000
//! times. The grandchild gets a new parent in the middle of a fork: process 1, which collects it in the end.
//!
//! On the old carrick this ended the run or hung (#4386).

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
const WRITE: u64 = number(1, 64);
const CLONE: u64 = number(56, 220);
const WAIT4: u64 = number(61, 260);
const EXIT_GROUP: u64 = number(231, 94);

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

const ROUNDS: i64 = 1000;
/// Each kind of process ends with a code of its own.
const CHILD: u64 = 1;
const GRANDCHILD: u64 = 2;
const LAST: u64 = 3;

/// wait(2): a code is in the second byte.
const fn ended_with(code: u64) -> u32 {
    (code as u32) << 8
}

fn grandchild() -> ! {
    for _ in 0..3 {
        let last = fork();
        if last == 0 {
            exit(LAST)
        }
        if end_of(last) != ended_with(LAST) {
            exit(1)
        }
    }
    exit(GRANDCHILD)
}

extern "C" fn main(_: *const u64) -> ! {
    for _ in 0..ROUNDS {
        let child = fork();
        if child == 0 {
            if fork() == 0 {
                grandchild()
            }
            exit(CHILD)
        }
        if end_of(child) != ended_with(CHILD) {
            exit(1)
        }
    }
    say(b"children: ", ROUNDS);
    let mut inherited = 0;
    let answer = loop {
        let mut end = 0u32;
        let answer = call(WAIT4, [u64::MAX, &raw mut end as u64]);
        if answer < 0 {
            break answer;
        }
        if end != ended_with(GRANDCHILD) {
            exit(1)
        }
        inherited += 1;
    };
    say(b"grandchildren that process 1 inherited: ", inherited);
    say(b"the last wait answers ", answer);
    exit(0)
}
