#![no_std]
#![no_main]

//! Program that reads the first file of its image with `READ_FIRST = 14`, and writes it out. It `EXIT`s with 0, or with 1 if
//! there is no such file, or it has more than 64 bytes.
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
    "sub rsp, 64",
    "mov eax, 14",
    "mov rdi, rsp",
    "mov esi, 64",
    "syscall",
    "mov ebx, 1",
    // What a refusal looks like is far more.
    "cmp rax, 64",
    "ja 2f",
    "mov rsi, rax",
    "mov eax, 1",
    "mov rdi, rsp",
    "syscall",
    "xor ebx, ebx",
    "2:",
    "mov eax, 2",
    "mov edi, ebx",
    "syscall",
    "ud2",
);

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "sub sp, sp, #64",
    "mov x8, #14",
    "mov x0, sp",
    "mov x1, #64",
    "svc #0",
    "mov x19, #1",
    // What a refusal looks like is far more.
    "cmp x0, #64",
    "b.hi 2f",
    "mov x1, x0",
    "mov x8, #1",
    "mov x0, sp",
    "svc #0",
    "mov x19, #0",
    "2:",
    "mov x8, #2",
    "mov x0, x19",
    "svc #0",
    "brk #0",
);
