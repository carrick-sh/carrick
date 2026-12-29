#![no_std]
#![no_main]

//! Program that reads the page for 300 ms as fast as it can, in turns as two halves and as one number. It `EXIT`s with 1 if a time is
//! ever earlier than the one before, and with 0 otherwise.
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
    "mov rbx, [r12]",
    "mov r13, rbx",
    "add r13, 300000000",
    "2:",
    "mov eax, [r12 + 4]",
    "mov ecx, [r12]",
    "mov edx, [r12 + 8]",
    "cmp eax, edx",
    "jne 2b",
    "shl rax, 32",
    "or rax, rcx",
    "cmp rax, rbx",
    "jb 9f",
    "mov rbx, [r12]",
    "cmp rbx, rax",
    "jb 9f",
    "cmp rbx, r13",
    "jb 2b",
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
    "add x23, x20, #4",
    "add x24, x20, #8",
    "ldar x19, [x20]",
    "mov x22, #0xa300",
    "movk x22, #0x11e1, lsl #16",
    "add x21, x19, x22",
    "2:",
    "ldar w9, [x23]",
    "ldar w10, [x20]",
    "ldar w11, [x24]",
    "cmp w9, w11",
    "b.ne 2b",
    "orr x9, x10, x9, lsl #32",
    "cmp x9, x19",
    "b.lo 9f",
    "ldar x19, [x20]",
    "cmp x19, x9",
    "b.lo 9f",
    "cmp x19, x21",
    "b.lo 2b",
    "mov x0, #0",
    "8:",
    "mov x8, #2",
    "svc #0",
    "brk #0",
    "9:",
    "mov x0, #1",
    "b 8b",
);
