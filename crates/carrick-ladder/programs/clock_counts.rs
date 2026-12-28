#![no_std]
#![no_main]

//! Program that counts down from 1,000,000,000 and never looks at the page. So `what_a_step_costs` runs it with and without one. It makes no
//! other call than `EXIT`, with 0.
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
    "mov rbx, 1000000000",
    "2:",
    "dec rbx",
    "jnz 2b",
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
    "mov x19, #0xca00",
    "movk x19, #0x3b9a, lsl #16",
    "2:",
    "subs x19, x19, #1",
    "b.ne 2b",
    "mov x0, #0",
    "8:",
    "mov x8, #2",
    "svc #0",
    "brk #0",
);
