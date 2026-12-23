#![no_std]
#![no_main]

//! Program that passes the toy's token with `MEET = 8` until two CPUs have met there 20 times, and `EXIT`s with how
//! often that was. One of the toy's error codes is far more, so it ends the program too.
//!
//! Flat position-independent code of at most 256 bytes. The calls are as in `toy_token.rs`.

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "2:",
    "mov eax, 8",
    "syscall",
    "cmp rax, 20",
    "jb 2b",
    "mov rdi, rax",
    "mov eax, 2",
    "syscall",
    "ud2",
);

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "2:",
    "mov x8, #8",
    "svc #0",
    "cmp x0, #20",
    "b.lo 2b",
    "mov x8, #2",
    "svc #0",
    "brk #0",
);
