#![no_std]
#![no_main]

//! Toy program that writes the same line until it can't.
//!
//! Flat position-independent code of at most 256 bytes. The calls are as in `toy_token.rs`.
//!
//! A line may go out in part, and only the next call hears why. So it goes on after every answer from 1 to the
//! length of the line. It `EXIT`s with 0 if the last answer was `NoOutput` (`u64::MAX - 2`), and with 1 if it was
//! anything else.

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
    "mov esi, 11",
    "syscall",
    "lea rcx, [rax - 1]",
    "cmp rcx, 11",
    "jb 2b",
    "xor edi, edi",
    "cmp rax, -3",
    "je 3f",
    "mov edi, 1",
    "3:",
    "mov eax, 2",
    "syscall",
    "ud2",
    "4:",
    ".ascii \"still here\\n\"",
);

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "adr x19, 4f",
    "2:",
    "mov x8, #1",
    "mov x0, x19",
    "mov x1, #11",
    "svc #0",
    "sub x9, x0, #1",
    "cmp x9, #11",
    "b.lo 2b",
    // x0 is `u64::MAX - 2` exactly if x0 + 3 is 0.
    "cmn x0, #3",
    "cset x0, ne",
    "mov x8, #2",
    "svc #0",
    "brk #0",
    "4:",
    ".ascii \"still here\\n\"",
);
