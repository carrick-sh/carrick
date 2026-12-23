#![no_std]
#![no_main]

//! Toy program that keeps a number in every kind of place while it waits for the token, 100 times.
//!
//! Flat position-independent code of at most 256 bytes. The calls are as in `toy_token.rs`.
//!
//! The number is the last answer to `PASS`, so no other program has the same. It `EXIT`s with 0 if it always
//! finds its number again, and otherwise with the last of these that went wrong:
//! - 1: a call was refused.
//! - 2: a register had changed: a vector register, the thread pointer or an ordinary one.
//! - 3: one of the first two wasn't zero at the start.
//! - 4: its stack had changed.
//!
//! It goes on after that, because another program may wait for it to pass the token.

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "xor r13d, r13d",
    "movq rax, xmm15",
    "rdfsbase rdx",
    "or rax, rdx",
    "jz 2f",
    "mov r13d, 3",
    "2:",
    "mov ebx, 100",
    "3:",
    "mov eax, 4",
    "syscall",
    "cmp rax, -5",
    "jb 4f",
    "mov r13d, 1",
    "4:",
    "mov r12, rax",
    "movq xmm15, rax",
    "wrfsbase rax",
    "mov [rsp - 16], rax",
    // The others run while it waits.
    "mov eax, 4",
    "syscall",
    "cmp rax, -5",
    "jb 5f",
    "mov r13d, 1",
    "5:",
    "movq rax, xmm15",
    "rdfsbase rdx",
    "cmp rax, r12",
    "jne 6f",
    "cmp rdx, r12",
    "je 7f",
    "6:",
    "mov r13d, 2",
    "7:",
    "cmp [rsp - 16], r12",
    "je 8f",
    "mov r13d, 4",
    "8:",
    "dec ebx",
    "jnz 3b",
    "mov eax, 2",
    "mov edi, r13d",
    "syscall",
    "ud2",
);

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".arch_extension fp",
    ".globl _start",
    "_start:",
    "mov x21, #0",
    "fmov x2, d15",
    "mrs x3, tpidr_el0",
    "orr x2, x2, x3",
    "cbz x2, 2f",
    "mov x21, #3",
    "2:",
    "mov x19, #100",
    "3:",
    "mov x8, #4",
    "svc #0",
    "cmn x0, #5",
    "b.cc 4f",
    "mov x21, #1",
    "4:",
    "mov x20, x0",
    "fmov d15, x0",
    "msr tpidr_el0, x0",
    "stur x0, [sp, #-16]",
    // The others run while it waits.
    "mov x8, #4",
    "svc #0",
    "cmn x0, #5",
    "b.cc 5f",
    "mov x21, #1",
    "5:",
    "fmov x2, d15",
    "mrs x3, tpidr_el0",
    "cmp x2, x20",
    "b.ne 6f",
    "cmp x3, x20",
    "b.eq 7f",
    "6:",
    "mov x21, #2",
    "7:",
    "ldur x2, [sp, #-16]",
    "cmp x2, x20",
    "b.eq 8f",
    "mov x21, #4",
    "8:",
    "subs x19, x19, #1",
    "b.ne 3b",
    "mov x8, #2",
    "mov x0, x21",
    "svc #0",
    "brk #0",
);
