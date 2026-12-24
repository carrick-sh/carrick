#![no_std]
#![no_main]

//! A few instructions that go in front of a program, so that it runs as somebody's child: `src/forms.rs` puts them into its
//! file. Process 1 forks. The child goes to where the program begins, with the stack and the registers that it would have found
//! there anyway, all of them 0. Its parent waits for it, and ends with the code that it ended with, or with 128 and the
//! number of the signal that ended it, as a shell says it. If one of its two calls fails it ends with 97.
//!
//! Whoever isn't process 1 goes to the program at once. A program that becomes itself is such a one: its file has these
//! instructions too.
//!
//! The second eight bytes are for whoever puts all this into a file: a branch to the program. Its target is in the instruction,
//! because a register with it would be left over.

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
    ".zero 3",
    "3:",
    ".byte 0xe9",
    ".long 0",
    // getpid
    "2:",
    "mov eax, 39",
    "syscall",
    "cmp rax, 1",
    "jne 4f",
    // clone(SIGCHLD, 0, 0, 0, 0)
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
    // The program. Its flags are clear too.
    "4:",
    "xor eax, eax",
    "xor ecx, ecx",
    "xor edi, edi",
    "xor r11d, r11d",
    "push 2",
    "popfq",
    "jmp 3b",
);

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "b 2f",
    ".balign 8",
    "3:",
    ".inst 0x14000000",
    ".zero 4",
    // getpid
    "2:",
    "mov x8, #172",
    "svc #0",
    "sub x0, x0, #1",
    "cbnz x0, 4f",
    // clone(SIGCHLD, 0, 0, 0, 0)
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
    // The program.
    "4:",
    "mov x0, xzr",
    "mov x8, xzr",
    "b 3b",
);
