#![no_std]
#![no_main]

//! Toy program that keeps a number in every kind of place while it waits for the token, 100 times.
//!
//! Flat position-independent code of at most 256 bytes. The calls are as in `toy_token.rs`.
//! The number is the last answer to `PASS`, so no other program has the same.
//!
//! `EXIT`s with 0 if it always finds its number again, and otherwise with:
//! - 1 if a call was refused,
//! - 2 if a register had changed: a vector register, the thread pointer or an ordinary one,
//! - 3 if one of the first two wasn't zero at the start,
//! - 4 if its stack had changed.

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "mov edi, 3",
    "movq rax, xmm15",
    "rdfsbase rdx",
    "or rax, rdx",
    "jnz 4f",
    "mov ebx, 100",
    "2:",
    "mov eax, 4",
    "syscall",
    "mov edi, 1",
    "cmp rax, -5",
    "jae 4f",
    "mov r12, rax",
    "movq xmm15, rax",
    "wrfsbase rax",
    "mov [rsp - 16], rax",
    // The others run while it waits.
    "mov eax, 4",
    "syscall",
    "mov edi, 1",
    "cmp rax, -5",
    "jae 4f",
    "mov edi, 2",
    "movq rax, xmm15",
    "cmp rax, r12",
    "jne 4f",
    "rdfsbase rax",
    "cmp rax, r12",
    "jne 4f",
    "mov edi, 4",
    "cmp [rsp - 16], r12",
    "jne 4f",
    "dec ebx",
    "jnz 2b",
    "xor edi, edi",
    "4:",
    "mov eax, 2",
    "syscall",
    "ud2",
);

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    ".arch_extension fp",
    "mov x1, #3",
    "fmov x2, d15",
    "mrs x3, tpidr_el0",
    "orr x2, x2, x3",
    "cbnz x2, 4f",
    "mov x19, #100",
    "2:",
    "mov x8, #4",
    "svc #0",
    "mov x1, #1",
    "cmn x0, #5",
    "b.cs 4f",
    "mov x20, x0",
    "fmov d15, x0",
    "msr tpidr_el0, x0",
    "stur x0, [sp, #-16]",
    // The others run while it waits.
    "mov x8, #4",
    "svc #0",
    "mov x1, #1",
    "cmn x0, #5",
    "b.cs 4f",
    "mov x1, #2",
    "fmov x2, d15",
    "cmp x2, x20",
    "b.ne 4f",
    "mrs x2, tpidr_el0",
    "cmp x2, x20",
    "b.ne 4f",
    "mov x1, #4",
    "ldur x2, [sp, #-16]",
    "cmp x2, x20",
    "b.ne 4f",
    "subs x19, x19, #1",
    "b.ne 2b",
    "mov x1, #0",
    "4:",
    "mov x8, #2",
    "mov x0, x1",
    "svc #0",
    "brk #0",
);
