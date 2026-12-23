#![no_std]
#![no_main]

//! Toy program that reads address 0, where nothing is. If it gets past that, it `EXIT`s with 0.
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
    "xor edi, edi",
    "mov rax, [rdi]",
    "mov eax, 2",
    "syscall",
    "ud2",
);

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "mov x0, #0",
    "ldr x1, [x0]",
    "mov x8, #2",
    "svc #0",
    "brk #0",
);
