#![no_std]
#![no_main]

//! Toy personality `hello`, compiled to flat position-independent code (<= 256 bytes).
//!
//! Assumed real-CPU `ToyRegs` ABI (pending confirmation on #4426):
//! - x86-64: `syscall` with `rax=call`, `rdi=a`, `rsi=b`, return in `rax`
//! - aarch64: `svc #0` with `x8=call`, `x0=a`, `x1=b`, return in `x0`
//! - `WRITE_LINE = 1`, `EXIT = 2` (from `crates/carrick-ladder/src/toy.rs`)

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "mov eax, 1",
    "lea rdi, [rip + 2f]",
    "mov esi, 15",
    "syscall",
    "mov eax, 2",
    "xor edi, edi",
    "syscall",
    "ud2",
    "2:",
    ".ascii \"hello from toy\\n\"",
);

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "mov x8, #1",
    "adr x0, 2f",
    "mov x1, #15",
    "svc #0",
    "mov x8, #2",
    "mov x0, #0",
    "svc #0",
    "brk #0",
    "2:",
    ".ascii \"hello from toy\\n\"",
);
