#![no_std]
#![no_main]

//! A thousand children live at once, each blocked in `read` on the same pipe. Then process 1 closes it, all of them wake, and each
//! that has read the end of the data ends with a code of its own. Process 1 knows whose code it has to be, by the number that
//! `fork` gave it.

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
const READ: u64 = number(0, 63);
const WRITE: u64 = number(1, 64);
const CLOSE: u64 = number(3, 57);
const CLONE: u64 = number(56, 220);
const WAIT4: u64 = number(61, 260);
const EXIT_GROUP: u64 = number(231, 94);
const PIPE2: u64 = number(293, 59);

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
/// All that `fork` asks of `clone`: a signal when the child ends.
const SIGCHLD: u64 = 17;
/// 0 in the child, and the child's number in its parent.
fn fork() -> u64 {
    must(call(CLONE, [SIGCHLD]))
}
/// Some child, and how it ended.
fn end_of_any() -> (u64, u32) {
    let mut status = 0;
    let child = must(call(WAIT4, [u64::MAX, &raw mut status as u64]));
    (child, status)
}
/// Its reading end, and its writing end.
fn pipe() -> [u64; 2] {
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64]));
    ends.map(u64::from)
}
fn close(end: u64) {
    must(call(CLOSE, [end]));
}
/// How many bytes came, 0 or 1.
fn take(from: u64) -> i64 {
    let mut byte = 0u8;
    call(READ, [from, &raw mut byte as u64, 1])
}
fn give(to: u64) -> i64 {
    call(WRITE, [to, b".".as_ptr() as u64, 1])
}

const CHILDREN: usize = 1000;
/// Of the child with this place in the row.
fn code_of(child: usize) -> u32 {
    1 + child as u32 % 100
}

extern "C" fn main(_: *const u64) -> ! {
    let (ready, gate) = (pipe(), pipe());
    // What `fork` said, until somebody has waited for that one.
    let mut all = [0; CHILDREN];
    for (child, pid) in all.iter_mut().enumerate() {
        *pid = fork();
        if *pid == 0 {
            close(gate[1]);
            must(give(ready[1]));
            close(ready[1]);
            let over = take(gate[0]) == 0;
            exit(if over { code_of(child).into() } else { 255 })
        }
    }
    // From here on only the children can write there. So if one ends too early, this doesn't wait for its byte.
    close(ready[1]);
    let mut alive = 0;
    for _ in 0..CHILDREN {
        alive += take(ready[0]);
    }
    say(b"children that live at once: ", alive);
    close(gate[1]);
    let ended = (0..CHILDREN).filter(|_| {
        let (pid, status) = end_of_any();
        let child = all.iter().position(|one| *one == pid);
        child.is_some_and(|child| {
            all[child] = 0;
            status == code_of(child) << 8
        })
    });
    say(
        b"children that ended with their own code: ",
        ended.count() as i64,
    );
    say(b"the last wait answers ", call(WAIT4, [u64::MAX]));
    exit(0)
}
