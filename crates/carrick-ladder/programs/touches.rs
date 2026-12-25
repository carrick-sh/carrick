#![no_std]
#![no_main]

//! `touches MIB PROCESSES`, only for the study of #4821: so many processes share so many MiB of new memory evenly, and each writes one
//! byte to every 4 KiB of its own part, all at the same time.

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
const MMAP: u64 = number(9, 222);
const CLONE: u64 = number(56, 220);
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
/// Its answer, or this program ends with 1.
fn must(answer: i64) -> u64 {
    if answer < 0 {
        exit(1)
    }
    answer as u64
}
/// All that `fork` asks of `clone`: a signal when the child ends.
const SIGCHLD: u64 = 17;
/// 0 in the child, and the child's number in its parent.
fn fork() -> u64 {
    must(call(CLONE, [SIGCHLD]))
}
/// How some child ended: wait(2) has the bits.
fn end_of(any: u64) -> u32 {
    let mut status = 0;
    must(call(WAIT4, [any, &raw mut status as u64]));
    status
}

/// Memory of its own that nobody has touched: mmap(2).
fn map(len: usize) -> *mut u8 {
    const PROT_READ_WRITE: u64 = 3;
    const MAP_PRIVATE_ANONYMOUS: u64 = 0x22;
    let how = [0, len as u64, PROT_READ_WRITE, MAP_PRIVATE_ANONYMOUS];
    let at = must(call(MMAP, [how[0], how[1], how[2], how[3], u64::MAX, 0]));
    core::ptr::with_exposed_provenance_mut(at as usize)
}

/// With any other arguments than those above it ends with 2.
fn wrong() -> ! {
    exit(2)
}
/// The arguments behind its name, if there are so many.
fn args(stack: *const u64) -> [Option<&'static str>; 2] {
    // SAFETY: that's how a program's first stack is: how many arguments, and then a pointer to each. Each is a string.
    let count = unsafe { *stack } as usize;
    if !(2..=3).contains(&count) {
        wrong()
    }
    [2, 3].map(|at| {
        // SAFETY: as above.
        let text = (at <= count).then(|| unsafe { CStr::from_ptr(*stack.add(at) as *const _) })?;
        Some(text.to_str().unwrap_or_else(|_| wrong()))
    })
}
fn number_in(text: &str) -> usize {
    text.parse().unwrap_or_else(|_| wrong())
}

fn touch(len: usize) {
    if len == 0 {
        return;
    }
    let first = map(len);
    for at in (0..len).step_by(4096) {
        // SAFETY: it is inside of that memory, and this program has one thread.
        unsafe { first.wrapping_add(at).write_volatile(1) }
    }
}
extern "C" fn main(stack: *const u64) -> ! {
    let [mib, processes] = args(stack);
    let (mib, processes) = (mib.map_or(0, number_in), processes.map_or(1, number_in));
    let part = (mib << 20) / processes;
    if processes == 1 {
        touch(part);
        exit(0)
    }
    for _ in 0..processes {
        if fork() == 0 {
            touch(part);
            exit(7)
        }
    }
    for _ in 0..processes {
        if end_of(u64::MAX) != 7 << 8 {
            exit(1)
        }
    }
    exit(0)
}
