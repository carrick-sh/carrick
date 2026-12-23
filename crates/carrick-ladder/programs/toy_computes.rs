#![no_std]
#![no_main]

//! Program that computes for about a tenth of a second between two calls, and never looks at an answer.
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
    "syscall",
    "mov ecx, 0x20000000",
    "3:",
    "dec ecx",
    "jnz 3b",
    "jmp 2b",
);

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "2:",
    "svc #0",
    "mov x9, #0x20000000",
    "3:",
    "subs x9, x9, #1",
    "b.ne 3b",
    "b 2b",
);
