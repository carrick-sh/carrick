#![no_std]
#![no_main]

//! `start [NAME=VALUE]... /PROGRAM [ARGUMENT]...` becomes that program, on real Linux, as carrick would start it: with
//! these strings in its environment and no others, and with `/dev/null` as its standard input, only for reading.
//! Docker alone would open that for writing too, and give each program three strings of its own. It ends with 127 if
//! there is no such program.

use core::{arch::asm, ffi::CStr, panic::PanicInfo};

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    exit(99)
}

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "mov rdi, rsp",
    "call {main}",
    main = sym main,
);
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "mov x0, sp",
    "bl {main}",
    main = sym main,
);

/// The number of each call on x86-64 and on arm64: syscalls(2).
const fn number(x86: u64, arm: u64) -> u64 {
    if cfg!(target_arch = "x86_64") {
        x86
    } else {
        arm
    }
}
const DUP3: u64 = number(292, 24);
const OPENAT: u64 = number(257, 56);
const CLOSE: u64 = number(3, 57);
const EXECVE: u64 = number(59, 221);
const EXIT_GROUP: u64 = number(231, 94);

/// What isn't given is 0.
fn call<const N: usize>(n: u64, args: [u64; N]) -> i64 {
    let arg = |which: usize| args.get(which).copied().unwrap_or(0);
    let answer;
    #[cfg(target_arch = "x86_64")]
    // SAFETY: each caller below gives it memory of its own.
    unsafe {
        asm!("syscall", inlateout("rax") n => answer, in("rdi") arg(0), in("rsi") arg(1), in("rdx") arg(2),
            in("r10") arg(3), in("r8") arg(4), lateout("rcx") _, lateout("r11") _)
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: each caller below gives it memory of its own.
    unsafe {
        asm!("svc #0", in("x8") n, inlateout("x0") arg(0) => answer, in("x1") arg(1), in("x2") arg(2),
            in("x3") arg(3), in("x4") arg(4))
    }
    answer
}
fn exit(code: u64) -> ! {
    call(EXIT_GROUP, [code]);
    loop {}
}
/// Its answer, or this program ends with 1.
fn must(answer: i64) -> u64 {
    if answer < 0 {
        exit(1)
    }
    answer as u64
}
/// More strings than any program of ours gets.
const MOST: usize = 8;

extern "C" fn main(stack: *const u64) -> ! {
    let null = must(call(OPENAT, [0, c"/dev/null".as_ptr() as u64]));
    must(call(DUP3, [null, 0]));
    must(call(CLOSE, [null]));

    let mut env = [0u64; MOST + 1];
    // SAFETY: that's how a program's first stack is: how many arguments, a pointer to each, and then a null pointer.
    let args = unsafe {
        let mut at = stack.add(2);
        for string in &mut env[..MOST] {
            if *at == 0 || !CStr::from_ptr(*at as *const _).to_bytes().contains(&b'=') {
                break;
            }
            *string = *at;
            at = at.add(1);
        }
        at
    };
    // SAFETY: as above.
    let program = unsafe { *args };
    call(EXECVE, [program, args as u64, env.as_ptr() as u64]);
    exit(127)
}
