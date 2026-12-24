#![no_std]
#![no_main]

//! Program that asks with `COUNT = 13` what the whole kernel has in use once nobody else does anything, and writes the
//! answer as it is: three numbers of 64 bits. It `EXIT`s with the answer of that call, which is 0.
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
    "sub rsp, 24",
    "mov eax, 13",
    "mov rdi, rsp",
    "mov esi, 24",
    "syscall",
    "mov ebx, eax",
    "mov eax, 1",
    "mov rdi, rsp",
    "mov esi, 24",
    "syscall",
    "mov eax, 2",
    "mov edi, ebx",
    "syscall",
    "ud2",
);

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "sub sp, sp, #32",
    "mov x8, #13",
    "mov x0, sp",
    "mov x1, #24",
    "svc #0",
    "mov x19, x0",
    "mov x8, #1",
    "mov x0, sp",
    "mov x1, #24",
    "svc #0",
    "mov x8, #2",
    "mov x0, x19",
    "svc #0",
    "brk #0",
);
