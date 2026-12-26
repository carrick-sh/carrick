#![no_std]
#![no_main]

//! Program that breaks up the free memory of the whole machine with `HOARD = 18`, and keeps it so until its input ends. A single byte
//! on its output says that it's done. It `EXIT`s with the answer of that call.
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
    "mov eax, 18",
    "lea rdi, [rsp - 16]",
    "mov esi, 1",
    "syscall",
    "mov edi, eax",
    "mov eax, 2",
    "syscall",
    "ud2",
);

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "mov x8, #18",
    "sub x0, sp, #16",
    "mov x1, #1",
    "svc #0",
    "mov x8, #2",
    "svc #0",
    "brk #0",
);
