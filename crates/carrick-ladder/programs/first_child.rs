#![no_std]
#![no_main]

//! The smallest program that needs a second process. It writes 1 into a page and forks. The child writes 2 into the
//! same page, says what it reads there, and ends with 7. The parent waits for it, says what it reads there itself and
//! how the child ended, and ends with 0.
//!
//! `first_child child` does all of that in a forked child. Then process 1 waits, and ends with that child's code.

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
const WRITE: u64 = number(1, 64);
const CLONE: u64 = number(56, 220);
const WAIT4: u64 = number(61, 260);
const EXIT_GROUP: u64 = number(231, 94);

/// All that `fork` asks of `clone`: a signal when the child ends.
const SIGCHLD: u64 = 17;

/// What isn't given is 0. So `clone` gets no stack and no thread pointer, in whichever order it wants them.
fn call<const N: usize>(n: u64, args: [u64; N]) -> i64 {
    let arg = |which: usize| args.get(which).copied().unwrap_or(0);
    let answer;
    #[cfg(target_arch = "x86_64")]
    // SAFETY: each caller below gives it memory of its own.
    unsafe {
        asm!("syscall", inlateout("rax") n => answer, in("rdi") arg(0), in("rsi") arg(1), in("rdx") arg(2),
            in("r10") arg(3), in("r8") arg(4), lateout("rcx") _, lateout("r11") _)
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: each caller below gives it memory of its own.
    unsafe {
        asm!("svc #0", in("x8") n, inlateout("x0") arg(0) => answer, in("x1") arg(1), in("x2") arg(2),
            in("x3") arg(3), in("x4") arg(4))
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
/// The words, a number from 0 to 9, and a newline, all in one `write`.
fn say(words: &[u8], number: u8) {
    let mut line = [0; 64];
    let mut len = 0;
    for &byte in words.iter().chain(&[b'0' + number, b'\n']) {
        line[len] = byte;
        len += 1;
    }
    if number > 9 || call(WRITE, [1, line.as_ptr() as u64, len as u64]) != len as i64 {
        exit(1)
    }
}

/// 0 in the child, and the child's number in its parent.
fn fork() -> u64 {
    must(call(CLONE, [SIGCHLD]))
}
/// The code that this child ended with. It has to be the one that the wait finds, and to have ended by itself.
fn code_of(child: u64) -> u8 {
    let mut status = 0u32;
    if must(call(WAIT4, [child, &raw mut status as u64])) != child || status & 0xff != 0 {
        exit(1)
    }
    (status >> 8) as u8
}

#[repr(C, align(4096))]
struct Page([u8; 4096]);
static mut PAGE: Page = Page([0; 4096]);

fn read() -> u8 {
    // SAFETY: it is this program's own page. Volatile, or the compiler remembers what it wrote and reads nothing.
    unsafe { (&raw const PAGE).cast::<u8>().read_volatile() }
}
fn write(byte: u8) {
    // SAFETY: as above.
    unsafe { (&raw mut PAGE).cast::<u8>().write_volatile(byte) }
}

fn first_child() -> ! {
    write(1);
    let child = fork();
    if child == 0 {
        write(2);
        say(b"child: the page has ", read());
        exit(7)
    }
    let code = code_of(child);
    say(b"parent: the page has ", read());
    say(b"parent: the child ended with ", code);
    exit(0)
}

extern "C" fn main(stack: *const u64) -> ! {
    // SAFETY: that's how a program's first stack is: how many arguments, and then a pointer to each.
    let (count, second) = unsafe { (*stack, *stack.add(2)) };
    match count {
        1 => first_child(),
        // SAFETY: there are two, and each is a string.
        2 if unsafe { CStr::from_ptr(second as *const _) } == c"child" => match fork() {
            0 => first_child(),
            child => exit(code_of(child).into()),
        },
        _ => exit(2),
    }
}
