#![no_std]
#![no_main]

//! It becomes `/second_program` itself, without a child. Before that it asks for two programs that aren't there, and has
//! to go on after each. It has written to a page that the other program has too, and whose zeros that one wants to see.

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
const EXECVE: u64 = number(59, 221);
const EXIT_GROUP: u64 = number(231, 94);

fn call(n: u64, [first, second, third]: [u64; 3]) -> i64 {
    let answer;
    #[cfg(target_arch = "x86_64")]
    // SAFETY: each caller below gives it memory of its own.
    unsafe {
        asm!("syscall", inlateout("rax") n => answer, in("rdi") first, in("rsi") second, in("rdx") third,
            lateout("rcx") _, lateout("r11") _)
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: each caller below gives it memory of its own.
    unsafe {
        asm!("svc #0", in("x8") n, inlateout("x0") first => answer, in("x1") second, in("x2") third)
    }
    answer
}
fn exit(code: u64) -> ! {
    call(EXIT_GROUP, [code, 0, 0]);
    loop {}
}
fn say(line: &[u8]) {
    if call(WRITE, [1, line.as_ptr() as u64, line.len() as u64]) != line.len() as i64 {
        exit(1)
    }
}

#[repr(C, align(4096))]
struct Page([u8; 4096]);
static mut PAGE: Page = Page([0; 4096]);

/// It returns only if it failed.
fn execve(path: &CStr) -> i64 {
    let text = |text: &CStr| text.as_ptr() as u64;
    let args = [text(c"another name"), text(c""), text(c"two words"), 0];
    let env = [text(c"A=1"), text(c"B="), 0];
    call(
        EXECVE,
        [text(path), args.as_ptr() as u64, env.as_ptr() as u64],
    )
}

extern "C" fn main(_: *const u64) -> ! {
    // SAFETY: it is this program's own page. Volatile, or the compiler leaves it out.
    unsafe { (&raw mut PAGE).cast::<u8>().write_volatile(1) }
    const ENOENT: i64 = -2;
    if execve(c"/no_such_program") != ENOENT || execve(c"") != ENOENT {
        exit(1)
    }
    say(b"first: it goes on\n");
    execve(c"/second_program");
    exit(1)
}
