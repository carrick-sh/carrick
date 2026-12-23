#![no_std]
#![no_main]

//! Program that makes one call after another, and never looks at an answer.
//!
//! Flat position-independent code of at most 256 bytes. The calls are as in `toy_token.rs`.

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(".globl _start", "_start:", "2:", "syscall", "jmp 2b",);

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(".globl _start", "_start:", "2:", "svc #0", "b 2b",);
