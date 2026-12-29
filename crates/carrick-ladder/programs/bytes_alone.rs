#![no_std]
#![no_main]

//! Independent processes that each write and read one byte through a pipe of their own, as often
//! as the argument says. Nobody sleeps or wakes another process, so `against-docker` measures pipe
//! calls in parallel across CPUs.
//!
//! Its argument is one text, such as `3000000 8`:
//! - how many bytes each process writes and reads back;
//! - how many processes run side by side (1 to 32).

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
const CLONE: u64 = number(56, 220);
const WAIT4: u64 = number(61, 260);
const EXIT_GROUP: u64 = number(231, 94);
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
fn say(words: &[u8], number: u64) {
    let mut line = [0; 128];
    let mut at = line.len() - 1;
    line[at] = b'\n';
    let mut rest = number;
    loop {
        at -= 1;
        line[at] = b'0' + (rest % 10) as u8;
        rest /= 10;
        if rest == 0 {
            break;
        }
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

/// Parses `"<rounds> <processes>"` from argv[1]. With any other arguments it ends with 2.
fn parse_args(stack: *const u64) -> (u64, u64) {
    // SAFETY: that's how a program's first stack is: how many arguments, and then a pointer to each.
    let (count, second) = unsafe { (*stack, *stack.add(2)) };
    if count != 2 {
        exit(2)
    }
    // SAFETY: there are two arguments, and argv[1] is a NUL-terminated string.
    let Ok(words) = unsafe { CStr::from_ptr(second as *const _) }.to_str() else {
        exit(2)
    };
    let Some((rounds_str, procs_str)) = words.split_once(' ') else {
        exit(2)
    };
    let (Ok(rounds), Ok(procs)) = (rounds_str.parse::<u64>(), procs_str.parse::<u64>()) else {
        exit(2)
    };
    if rounds == 0 || procs == 0 || procs > 32 {
        exit(2)
    }
    (rounds, procs)
}

fn by_itself(rounds: u64) -> ! {
    let mine = pipe();
    let mut came = 0u64;
    let send = b'.';
    while came < rounds {
        if call(WRITE, [mine[1], &raw const send as u64, 1]) != 1 {
            break;
        }
        let mut got = 0u8;
        if call(READ, [mine[0], &raw mut got as u64, 1]) != 1 || got != send {
            break;
        }
        came += 1;
    }
    close(mine[0]);
    close(mine[1]);
    exit(u64::from(came != rounds))
}

extern "C" fn main(stack: *const u64) -> ! {
    let (rounds, procs) = parse_args(stack);
    for _ in 0..procs {
        if fork() == 0 {
            by_itself(rounds)
        }
    }
    let mut status = 0u32;
    let mut finished = 0u64;
    for _ in 0..procs {
        must(call(WAIT4, [u64::MAX, &raw mut status as u64]));
        if status != 0 {
            exit(3)
        }
        finished += 1;
    }
    say(b"processes that finished: ", finished);
    say(b"bytes per process: ", rounds);
    exit(0)
}
