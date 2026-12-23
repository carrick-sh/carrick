#![no_std]
#![no_main]

//! Toy program whose first instruction isn't one. If it gets past that, it `EXIT`s with 0.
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
    "ud2",
    "mov eax, 2",
    "xor edi, edi",
    "syscall",
    "ud2",
);

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "udf #0",
    "mov x8, #2",
    "mov x0, #0",
    "svc #0",
    "brk #0",
);
