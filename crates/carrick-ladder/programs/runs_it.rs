#![no_std]
#![no_main]

//! `runs_it /PROGRAM [ARGUMENT]...` forks, and its child becomes that program, with these arguments and with the environment that
//! this one has. That is how a shell starts one. It waits for the child, and ends with the code that it ended with, or with 128
//! and the number of the signal that ended it, as a shell says it. If one of its calls fails, it ends with 97.

use core::{arch::asm, panic::PanicInfo};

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
const CLONE: u64 = number(56, 220);
const EXECVE: u64 = number(59, 221);
const WAIT4: u64 = number(61, 260);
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
/// All that `fork` asks of `clone`: a signal when the child ends.
const SIGCHLD: u64 = 17;

extern "C" fn main(stack: *const u64) -> ! {
    // SAFETY: that's how a program's first stack is: how many arguments, a pointer to each, a 0, and then the environment.
    let (path, args, env) = unsafe {
        let count = *stack as usize;
        (
            *stack.add(2),
            stack.add(2) as u64,
            stack.add(count + 2) as u64,
        )
    };
    let child = call(CLONE, [SIGCHLD]);
    if child == 0 {
        call(EXECVE, [path, args, env]);
        exit(97)
    }
    let mut end = 0u32;
    if child < 0 || call(WAIT4, [child as u64, &raw mut end as u64]) != child {
        exit(97)
    }
    // wait(2) has the bits.
    exit(match end & 0x7f {
        0 => u64::from(end >> 8 & 0xff),
        signal => u64::from(128 + signal),
    })
}
