#![no_std]
#![no_main]

//! Process 1 sleeps until any child has ended, and then one ends that has children itself. Some of those have ended before,
//! and some end just then. All of them become process 1's in one step: it hears of their parent first, and by then it can
//! already wait for each of them by its number.
//!
//! Nobody else in this container makes processes, so a child's children have the next numbers after its own.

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
const ANY: u64 = u64::MAX;
/// wait(2): there is no such child.
const ECHILD: i64 = -10;
/// Which child that is, or that there is none. And how it ended: wait(2) has the bits. Any other error ends this program, or it
/// would go on to fork, and nobody would ever wait for all those children.
fn wait(whom: u64) -> (i64, u32) {
    let mut status = 0u32;
    let child = call(WAIT4, [whom, &raw mut status as u64]);
    if child != ECHILD {
        must(child);
    }
    (child, status)
}

const ROUNDS: i64 = 1000;
/// The parent ends with this code, and its children with the ones after it.
const PARENT: u64 = 1;

/// wait(2): a code is in the second byte.
const fn ended_with(code: u64) -> u32 {
    (code as u32) << 8
}

extern "C" fn main(_: *const u64) -> ! {
    let (mut parent_first, mut found) = (0, 0);
    for round in 0..ROUNDS {
        // From 1 to 20.
        let children = round as u64 % 20 + 1;
        let parent = fork();
        if parent == 0 {
            for n in 1..=children {
                if fork() == 0 {
                    exit(PARENT + n)
                }
            }
            exit(PARENT)
        }
        if wait(ANY) == (parent as i64, ended_with(PARENT)) {
            parent_first += 1;
        }
        // The last one first, because that one has had the least time.
        let found_all = (1..=children).rev().all(|n| {
            let child = parent + n;
            wait(child) == (child as i64, ended_with(PARENT + n))
        });
        if found_all {
            found += 1;
        }
        if wait(ANY).0 >= 0 {
            say(b"another child, in round ", round);
            exit(1)
        }
    }
    say(b"rounds: ", ROUNDS);
    say(b"process 1 heard of the parent first: ", parent_first);
    say(b"and then found each of its children: ", found);
    say(b"the last wait answers ", wait(ANY).0);
    exit(0)
}
