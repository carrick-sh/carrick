#![no_std]
#![no_main]

//! A parent that ignores SIGCHLD forks 2,000 times, and each child ends at once. So children are always ending while their parent
//! forks. Nobody collects them: wait(2) says that they leave nothing behind, and that a last `wait4` waits until all have gone.
//!
//! The parent has 64 MiB, so each fork takes a while. On the old carrick this ended every run (#4386).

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
const WRITE: u64 = number(1, 64);
const MMAP: u64 = number(9, 222);
const RT_SIGACTION: u64 = number(13, 134);
const SCHED_YIELD: u64 = number(24, 124);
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
/// The words, a number and a newline, all in one `write`.
fn say(words: &[u8], number: i64) {
    let mut line = [0; 128];
    let mut at = line.len() - 1;
    line[at] = b'\n';
    let mut rest = number.unsigned_abs();
    loop {
        at -= 1;
        line[at] = b'0' + (rest % 10) as u8;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    if number < 0 {
        at -= 1;
        line[at] = b'-';
    }
    for &byte in words.iter().rev() {
        at -= 1;
        line[at] = byte;
    }
    let line = &line[at..];
    if call(WRITE, [1, line.as_ptr() as u64, line.len() as u64]) != line.len() as i64 {
        exit(1)
    }
}
/// Memory of its own that nobody has touched: mmap(2).
fn map(len: usize, protection: u64) -> *mut u8 {
    const MAP_PRIVATE_ANONYMOUS: u64 = 0x22;
    let at = must(call(
        MMAP,
        [
            0,
            len as u64,
            protection,
            MAP_PRIVATE_ANONYMOUS,
            u64::MAX,
            0,
        ],
    ));
    core::ptr::with_exposed_provenance_mut(at as usize)
}

const LEN: usize = 64 << 20;
const PAGE: usize = 4096;
const ROUNDS: usize = 2000;
const SIGCHLD: u64 = 17;
const SIG_IGN: u64 = 1;
const EAGAIN: i64 = -11;

extern "C" fn main(_: *const u64) -> ! {
    // sigaction(2). Nobody reads the last three without a handler.
    let action = [SIG_IGN, 0, 0, 0];
    must(call(RT_SIGACTION, [SIGCHLD, action.as_ptr() as u64, 0, 8]));
    let memory = map(LEN, 3);
    let write = |page: usize, byte| {
        // SAFETY: it is inside of the memory above, and this program has one thread.
        unsafe { memory.add(page * PAGE).write_volatile(byte) }
    };
    for page in 0..LEN / PAGE {
        write(page, 1);
    }
    for round in 0..ROUNDS {
        let child = loop {
            match call(CLONE, [SIGCHLD]) {
                // Too many are still ending: clone(2).
                EAGAIN => call(SCHED_YIELD, []),
                answer => break must(answer),
            };
        };
        if child == 0 {
            exit(0)
        }
        write(round % (LEN / PAGE), 2);
    }
    say(b"forks: ", ROUNDS as i64);
    say(b"the last wait answers ", call(WAIT4, [u64::MAX]));
    exit(0)
}
