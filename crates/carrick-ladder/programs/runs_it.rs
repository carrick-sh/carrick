#![no_std]
#![no_main]

//! `runs_it /PROGRAM [ARGUMENT]...` forks, and its child becomes that program, with these arguments and with the environment that
//! this one has. That is how a shell starts one. It waits for the child, and ends with the code that it ended with, or with 128
//! and the number of the signal that ended it, as a shell says it. If one of its calls fails, it ends with 97.
//!
//! Before the `execve` the child leaves much behind that an `execve` has to clear: execve(2). A program that finds some of it says
//! something else than its record. The program itself knows nothing of that.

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
const MMAP: u64 = number(9, 222);
const BRK: u64 = number(12, 214);
const RT_SIGACTION: u64 = number(13, 134);
const CLONE: u64 = number(56, 220);
const EXECVE: u64 = number(59, 221);
const WAIT4: u64 = number(61, 260);
const SIGALTSTACK: u64 = number(131, 132);
#[cfg(target_arch = "x86_64")]
const ARCH_PRCTL: u64 = 158;
const SET_TID_ADDRESS: u64 = number(218, 96);
const EXIT_GROUP: u64 = number(231, 94);
const SET_ROBUST_LIST: u64 = number(273, 99);
const DUP3: u64 = number(292, 24);

/// What isn't given is 0.
fn call<const N: usize>(n: u64, args: [u64; N]) -> i64 {
    let arg = |which: usize| args.get(which).copied().unwrap_or(0);
    let answer;
    #[cfg(target_arch = "x86_64")]
    // SAFETY: each caller below gives it memory of its own.
    unsafe {
        asm!("syscall", inlateout("rax") n => answer, in("rdi") arg(0), in("rsi") arg(1), in("rdx") arg(2),
            in("r10") arg(3), in("r8") arg(4), in("r9") arg(5), lateout("rcx") _, lateout("r11") _)
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: each caller below gives it memory of its own.
    unsafe {
        asm!("svc #0", in("x8") n, inlateout("x0") arg(0) => answer, in("x1") arg(1), in("x2") arg(2),
            in("x3") arg(3), in("x4") arg(4), in("x5") arg(5))
    }
    answer
}
fn exit(code: u64) -> ! {
    call(EXIT_GROUP, [code]);
    loop {}
}
/// What it answers, unless it fails.
fn must(answer: i64) -> u64 {
    if answer < 0 { exit(97) } else { answer as u64 }
}
/// All that `fork` asks of `clone`: a signal when the child ends.
const SIGCHLD: u64 = 17;

/// Nobody sends it a signal, so this never runs, unless the handler is still there after the `execve`.
extern "C" fn handler(_: i32) {
    exit(96)
}
fn leave_much() {
    const PAGE: u64 = 4096;
    let touch = |at: u64| {
        // SAFETY: each caller below has just got this page, and nothing else is there.
        unsafe { (at as *mut u8).write_volatile(0x5a) }
    };
    // Every signal but SIGKILL and SIGSTOP: a handler on another stack, which returns nowhere, and holds back all others.
    const SA_ONSTACK_AND_RESTORER: u64 = 0x0800_0000 | 0x0400_0000;
    let to = handler as *const () as u64;
    let action = [to, SA_ONSTACK_AND_RESTORER, to, u64::MAX];
    for signal in (1..=64).filter(|signal| ![9, 19].contains(signal)) {
        must(call(RT_SIGACTION, [signal, action.as_ptr() as u64, 0, 8]));
    }
    // Memory below the program and in free room: PROT_READ and PROT_WRITE, and MAP_PRIVATE, MAP_ANONYMOUS and MAP_FIXED.
    const LOW: u64 = 0x1_0000;
    const PAGES: u64 = 16;
    let new = |at, how| must(call(MMAP, [at, PAGES * PAGE, 3, how, u64::MAX, 0]));
    for start in [new(LOW, 0x32), new(0, 0x22)] {
        (0..PAGES).for_each(|page| touch(start + page * PAGE))
    }
    let stack = [LOW, 0, PAGES * PAGE];
    must(call(SIGALTSTACK, [stack.as_ptr() as u64, 0]));
    let heap = must(call(BRK, [0]));
    if must(call(BRK, [heap + PAGES * PAGE])) != heap + PAGES * PAGE {
        exit(97)
    }
    touch(heap);
    // set_robust_list(2): a list with nothing in it. It leads back to itself.
    // SAFETY: that memory is there since just now, and nobody else uses it.
    unsafe { (LOW as *mut [u64; 3]).write_volatile([LOW, 0, 0]) }
    must(call(SET_ROBUST_LIST, [LOW, 24]));
    must(call(SET_TID_ADDRESS, [LOW]));
    const O_CLOEXEC: u64 = 0o2000000;
    for number in 3..40 {
        must(call(DUP3, [1, number, O_CLOEXEC]));
    }
    // The thread pointer.
    #[cfg(target_arch = "x86_64")]
    must(call(ARCH_PRCTL, [0x1002, LOW]));
    #[cfg(target_arch = "aarch64")]
    // SAFETY: this program has nothing that is a thread's own.
    unsafe {
        asm!("msr tpidr_el0, {}", in(reg) LOW)
    }
}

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
        leave_much();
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
