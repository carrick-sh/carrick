#![no_std]
#![no_main]

//! Toy program that writes twice as much as a stream holds, in one call, and does so 8 times.
//!
//! Flat position-independent code of at most 256 bytes. The calls are as in `toy_token.rs`.
//!
//! It fills its stack's page with the numbers from 0 to 511, 8 bytes each. The code's page lies right before
//! that one, so both are one piece of 8192 bytes. Each call is a `WRITE_AGAIN`, and writes the first 8177
//! of them 16 times. That isn't a whole number of pages, so each begins somewhere else in the stream's
//! buffer.
//!
//! It `EXIT`s with 0, or with 1 if a call hasn't written all.

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "lea rbx, [rsp - 4096]",
    "xor ecx, ecx",
    "2:",
    "mov [rbx + rcx * 8], rcx",
    "add ecx, 1",
    "cmp ecx, 512",
    "jne 2b",
    "lea rbx, [rip + _start]",
    "mov r12d, 8",
    "3:",
    "mov eax, 7",
    "mov rdi, rbx",
    "mov esi, 8177",
    "syscall",
    "cmp rax, 16 * 8177",
    "jne 4f",
    "sub r12d, 1",
    "jnz 3b",
    "mov eax, 2",
    "xor edi, edi",
    "syscall",
    "ud2",
    "4:",
    "mov eax, 2",
    "mov edi, 1",
    "syscall",
    "ud2",
);

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "sub x19, sp, #4096",
    "mov x1, #0",
    "2:",
    "str x1, [x19, x1, lsl #3]",
    "add x1, x1, #1",
    "cmp x1, #512",
    "b.ne 2b",
    "adr x19, _start",
    "mov x20, #8",
    "mov x21, #8177",
    "3:",
    "mov x8, #7",
    "mov x0, x19",
    "mov x1, x21",
    "svc #0",
    "cmp x0, x21, lsl #4",
    "b.ne 4f",
    "subs x20, x20, #1",
    "b.ne 3b",
    "mov x8, #2",
    "mov x0, #0",
    "svc #0",
    "brk #0",
    "4:",
    "mov x8, #2",
    "mov x0, #1",
    "svc #0",
    "brk #0",
);
