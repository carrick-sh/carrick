#![no_std]
#![no_main]

//! Program that reads the page in a loop until 100 ms are over by it. It makes no call before that, and `EXIT`s with 0.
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
    "mov r13, [r12]",
    "add r13, 100000000",
    "2:",
    "cmp [r12], r13",
    "jb 2b",
    "xor edi, edi",
    "8:",
    "mov eax, 2",
    "syscall",
    "ud2",
);

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "mov x20, #0x2008",
    "movk x20, #0x1, lsl #16",
    "ldr x21, [x20]",
    "mov x22, #0xe100",
    "movk x22, #0x5f5, lsl #16",
    "add x21, x21, x22",
    "2:",
    "ldr x9, [x20]",
    "cmp x9, x21",
    "b.lo 2b",
    "mov x0, #0",
    "8:",
    "mov x8, #2",
    "svc #0",
    "brk #0",
);
