#![no_std]
#![no_main]

//! How long a stack may get: setrlimit(2) has `RLIMIT_STACK`, which is 8 MiB here. It counts from where the stack ends, so
//! what a program finds there at its start is a part of it. A child looks at one byte, and its parent says how that ended.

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

const PAGE: u64 = 4096;
const LIMIT: u64 = 8 << 20;
/// Where the program's own path is, in the auxiliary vector: getauxval(3).
const AT_EXECFN: u64 = 31;

/// The page's end behind the last string, which is the program's path. Behind that Linux has a word of zeros.
///
/// # Safety
/// `stack` is what the program found in its stack pointer.
unsafe fn end_of_stack(stack: *const u64) -> u64 {
    // SAFETY: Linux puts the arguments there, then the environment and the auxiliary vector, each with a zero behind it.
    // Every string has a zero too.
    unsafe {
        let mut at = stack.add(*stack as usize + 2);
        while *at != 0 {
            at = at.add(1)
        }
        at = at.add(1);
        while *at != AT_EXECFN {
            if *at == 0 {
                exit(1)
            }
            at = at.add(2)
        }
        let mut path = *at.add(1) as *const u8;
        while *path != 0 {
            path = path.add(1)
        }
        (path as u64 + 1 + 8).next_multiple_of(PAGE)
    }
}
/// The signal that ends a child which writes to the byte so far below the end. 0 if none does.
fn write_at(words: &[u8], end: u64, below: u64) {
    let child = fork();
    if child == 0 {
        // SAFETY: a byte of its own stack, and nobody uses it. If it isn't there, the child ends.
        unsafe { ((end - below) as *mut u8).write_volatile(1) }
        exit(0)
    }
    say(words, (end_of(child) & 0x7f).into())
}

extern "C" fn main(stack: *const u64) -> ! {
    // SAFETY: it is.
    let end = unsafe { end_of_stack(stack) };
    write_at(b"the last byte ", end, 1);
    write_at(b"1 MiB below the end ", end, 1 << 20);
    write_at(b"8 MiB below the end ", end, LIMIT);
    write_at(b"  and a byte more ", end, LIMIT + 1);
    write_at(b"  and a page more ", end, LIMIT + PAGE);
    exit(0)
}
