#![no_std]
#![no_main]

//! Toy personality token-passing program, compiled to flat position-independent code (<= 256 bytes).
//!
//! Contract (confirmed on #4426; piece 1.2 adds `PASS` to `toy.rs`):
//! - x86-64: `syscall` with `rax=call`, `rdi=a`, `rsi=b`, answer in `rax`
//! - aarch64: `svc #0` with `x8=call`, `x0=a`, `x1=b`, answer in `x0`
//! - `EXIT = 2` (from `crates/carrick-ladder/src/toy.rs`)
//! - `PASS = 4`: takes nothing; waits for the token, hands it on, and answers with how often the
//!   token has been handed on in all, this time included.
//! - Calls `PASS` until the answer is at least `1_000_000`, then `EXIT`s with `0`.
//! - If the answer is a toy error code (`Refusal`: `u64::MAX - 4..=u64::MAX`), `EXIT`s with `1`.

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "2:",
    "mov eax, 4",
    "syscall",
    "cmp rax, -5",
    "jae 3f",
    "cmp rax, 1000000",
    "jb 2b",
    "mov eax, 2",
    "xor edi, edi",
    "syscall",
    "ud2",
    "3:",
    "mov eax, 2",
    "mov edi, 1",
    "syscall",
    "ud2",
);

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    // 1_000_000 = 0x000f_4240.
    "movz x2, #0x4240",
    "movk x2, #0x000f, lsl #16",
    "2:",
    "mov x8, #4",
    "svc #0",
    // Carry is set iff x0 + 5 >= 2^64, i.e. x0 >= u64::MAX - 4 (toy Refusal range).
    "cmn x0, #5",
    "b.cs 3f",
    "cmp x0, x2",
    "b.lo 2b",
    "mov x8, #2",
    "mov x0, #0",
    "svc #0",
    "brk #0",
    "3:",
    "mov x8, #2",
    "mov x0, #1",
    "svc #0",
    "brk #0",
);
