#![no_std]
#![no_main]

//! Toy program that writes the same line until it can't.
//!
//! Flat position-independent code of at most 256 bytes. The calls are as in `toy_token.rs`.
//!
//! It `EXIT`s with 0 if the last answer was `NoOutput` (`u64::MAX - 2`), and with 1 if it was anything else
//! but the length of the line. So the line has 8 bytes: a buffer of whole pages is never full in the middle of one.

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "lea rbx, [rip + 4f]",
    "2:",
    "mov eax, 1",
    "mov rdi, rbx",
    "mov esi, 8",
    "syscall",
    "cmp rax, 8",
    "je 2b",
    "xor edi, edi",
    "cmp rax, -3",
    "je 3f",
    "mov edi, 1",
    "3:",
    "mov eax, 2",
    "syscall",
    "ud2",
    "4:",
    ".ascii \"forever\\n\"",
);

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "adr x19, 4f",
    "2:",
    "mov x8, #1",
    "mov x0, x19",
    "mov x1, #8",
    "svc #0",
    "cmp x0, #8",
    "b.eq 2b",
    // x0 is `u64::MAX - 2` exactly if x0 + 3 is 0.
    "cmn x0, #3",
    "cset x0, ne",
    "mov x8, #2",
    "svc #0",
    "brk #0",
    "4:",
    ".ascii \"forever\\n\"",
);
