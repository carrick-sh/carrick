#![no_std]
#![no_main]

//! Program that never calls and never ends.
//!
//! Flat position-independent code of at most 256 bytes.

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(".globl _start", "_start:", "2:", "jmp 2b");

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(".globl _start", "_start:", "2:", "b 2b");
