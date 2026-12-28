#![no_std]
#![no_main]

//! Program that reads the page and then asks with `NOW`, 20,000 times. It `EXIT`s with 1 if an answer is ever earlier than what it has just
//! read, and with 0 otherwise.
//!
//! Flat position-independent code of at most 256 bytes, for the toy that has a page with the time (`src/toy.rs`). How long the machine has
//! run lies there at 0x12008, in nanoseconds: 64 bits, and the high 32 of them once more behind them. The calls are as in `toy_token.rs`,
//! and also `NOW = 20` and `SLEEP = 21`.

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "mov r12d, 0x12008",
    "mov ebx, 20000",
    "2:",
    "mov r13, [r12]",
    "mov eax, 20",
    "syscall",
    "cmp rax, r13",
    "jb 9f",
    "dec ebx",
    "jnz 2b",
    "xor edi, edi",
    "8:",
    "mov eax, 2",
    "syscall",
    "ud2",
    "9:",
    "mov edi, 1",
    "jmp 8b",
);

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "mov x20, #0x2008",
    "movk x20, #0x1, lsl #16",
    "mov x19, #20000",
    "2:",
    "ldr x21, [x20]",
    "mov x8, #20",
    "svc #0",
    "cmp x0, x21",
    "b.lo 9f",
    "subs x19, x19, #1",
    "b.ne 2b",
    "mov x0, #0",
    "8:",
    "mov x8, #2",
    "svc #0",
    "brk #0",
    "9:",
    "mov x0, #1",
    "b 8b",
);
