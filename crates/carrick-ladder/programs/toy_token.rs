#![no_std]
#![no_main]

//! Toy personality token-passing program, compiled to flat position-independent code (<= 256 bytes).
//!
//! Assumed real-CPU `ToyRegs` / `PASS` ABI (pending confirmation on #4426):
//! - x86-64: `syscall` with `rax=call`, `rdi=a`, `rsi=b`, return in `rax`
//! - aarch64: `svc #0` with `x8=call`, `x0=a`, `x1=b`, return in `x0`
//! - `EXIT = 2` (from `crates/carrick-ladder/src/toy.rs`), `PASS = 4` (from `SLICES.md` 1.2)
//! Calls `PASS(0, 0)` and exits with its return value.

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "mov eax, 4",
    "xor edi, edi",
    "xor esi, esi",
    "syscall",
    "mov rdi, rax",
    "mov eax, 2",
    "syscall",
    "ud2",
);

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "mov x8, #4",
    "mov x0, #0",
    "mov x1, #0",
    "svc #0",
    "mov x8, #2",
    "svc #0",
    "brk #0",
);
