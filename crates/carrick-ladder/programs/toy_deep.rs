#![no_std]
#![no_main]

//! Toy program that makes the call `GO_DOWN` = 17 once, and `EXIT`s with its answer.
//!
//! Its two arguments are 8 bytes each, right behind the code. Whoever launches it puts them there.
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
    "mov eax, 17",
    "mov rdi, [rip + 2f]",
    "mov rsi, [rip + 2f + 8]",
    "syscall",
    "mov rdi, rax",
    "mov eax, 2",
    "syscall",
    "ud2",
    ".balign 8",
    "2:",
);

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "adr x9, 2f",
    "ldp x0, x1, [x9]",
    "mov x8, #17",
    "svc #0",
    "mov x8, #2",
    "svc #0",
    "brk #0",
    ".balign 8",
    "2:",
);
