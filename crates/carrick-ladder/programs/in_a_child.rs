#![no_std]
#![no_main]

//! A few instructions that go in front of a program, so that it runs as somebody's child: `src/forms.rs` puts them into its
//! file. They fork. The child goes to where the program begins, with the stack and the registers that it would have found
//! there anyway, all of them 0. Its parent waits for it, and ends with the code that it ended with, or with 128 and the
//! number of the signal that ended it, as a shell says it. If one of its two calls fails it ends with 97.
//!
//! The second eight bytes are for whoever puts them into a file: how far it is from here to the program.

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "jmp 2f",
    ".balign 8",
    "3:",
    ".quad 0",
    // clone(SIGCHLD, 0, 0, 0, 0)
    "2:",
    "mov eax, 56",
    "mov edi, 17",
    "xor esi, esi",
    "xor edx, edx",
    "xor r10d, r10d",
    "xor r8d, r8d",
    "syscall",
    "test rax, rax",
    "js 7f",
    "jz 4f",
    // wait4(child, status, 0, 0)
    "mov ebx, eax",
    "mov edi, eax",
    "sub rsp, 16",
    "mov rsi, rsp",
    "mov eax, 61",
    "syscall",
    "cmp rax, rbx",
    "jne 7f",
    // wait(2) has the bits.
    "mov eax, [rsp]",
    "movzx edi, ah",
    "and eax, 0x7f",
    "jz 5f",
    "lea edi, [rax + 128]",
    "jmp 5f",
    "7:",
    "mov edi, 97",
    // exit_group
    "5:",
    "mov eax, 231",
    "syscall",
    "ud2",
    // The child. No register is left for the address, so it goes below the stack, where nobody looks.
    "4:",
    "lea rax, [rip + _start]",
    "add rax, [rip + 3b]",
    "mov [rsp - 8], rax",
    "xor eax, eax",
    "xor ecx, ecx",
    "xor edi, edi",
    "xor r11d, r11d",
    "jmp [rsp - 8]",
);

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "b 2f",
    ".balign 8",
    "3:",
    ".quad 0",
    // clone(SIGCHLD, 0, 0, 0, 0)
    "2:",
    "mov x8, #220",
    "mov x0, #17",
    "mov x1, xzr",
    "mov x2, xzr",
    "mov x3, xzr",
    "mov x4, xzr",
    "svc #0",
    "tbnz x0, #63, 7f",
    "cbz x0, 4f",
    // wait4(child, status, 0, 0)
    "mov x9, x0",
    "sub sp, sp, #16",
    "mov x1, sp",
    "mov x8, #260",
    "svc #0",
    "cmp x0, x9",
    "b.ne 7f",
    // wait(2) has the bits.
    "ldr w1, [sp]",
    "ubfx w0, w1, #8, #8",
    "ands w1, w1, #0x7f",
    "b.eq 5f",
    "add w0, w1, #128",
    "b 5f",
    "7:",
    "mov x0, #97",
    // exit_group
    "5:",
    "mov x8, #94",
    "svc #0",
    "brk #0",
    // The child. A branch needs a register for the address, so this one isn't 0.
    "4:",
    "adr x16, _start",
    "ldr x8, 3b",
    "add x16, x16, x8",
    "mov x8, xzr",
    "br x16",
);
