#![no_std]
#![no_main]

//! `kills_one PID` sends SIGKILL to that process, and ends with 0 if there was one. `docker exec` starts it in the container of
//! another program, because whoever watches from outside has no right to kill a process of root: `src/listen.rs`.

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
const KILL: u64 = number(62, 129);
const EXIT_GROUP: u64 = number(231, 94);
const SIGKILL: u64 = 9;

fn call(n: u64, args: [u64; 2]) -> i64 {
    let answer;
    #[cfg(target_arch = "x86_64")]
    // SAFETY: neither of the two calls touches memory.
    unsafe {
        asm!("syscall", inlateout("rax") n => answer, in("rdi") args[0], in("rsi") args[1],
            lateout("rcx") _, lateout("r11") _)
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: neither of the two calls touches memory.
    unsafe {
        asm!("svc #0", in("x8") n, inlateout("x0") args[0] => answer, in("x1") args[1])
    }
    answer
}
fn exit(code: u64) -> ! {
    call(EXIT_GROUP, [code, 0]);
    loop {}
}

/// `stack` is as Linux leaves it: how many arguments there are, and then their addresses.
extern "C" fn main(stack: *const usize) -> ! {
    // SAFETY: that is what is there.
    let whom = unsafe {
        if *stack != 2 {
            exit(2)
        }
        CStr::from_ptr(*stack.add(2) as *const _)
    };
    let whom = whom.to_str().ok().and_then(|whom| whom.parse().ok());
    // 0 would be everybody in this process group, and 1 is the program itself.
    let Some(whom @ 2..) = whom else { exit(2) };
    exit(u64::from(call(KILL, [whom, SIGKILL]) != 0))
}
